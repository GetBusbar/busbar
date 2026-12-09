// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! IF §12.19 (PLANE-CARRIER): the channel carrier driver over fake wires. A "child" is the far end of an in-memory
//! duplex: the test writes what the child writes and reads what core wrote to it. The plane's `demux` is a script
//! over the message text: `r<slot>|..` replies to a slot, `f<slot>|..` is that slot's final reply, `o|<tail>` is
//! DX_OUTSTANDING with that fallback tail, `b|<key>` is DX_BROADCAST under that key; anything else has no DEMUX.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use busbar_plugin_sdk::host_side::caller::BoxFut;
use busbar_plugin_sdk::plane::{
    CARRIER_STDIO, CH_FRAME_NDJSON, CH_PER_CALLER, CH_SERIAL, DX_BROADCAST, DX_FINAL,
    DX_OUTSTANDING, DX_RESIGHT, P_SIGNAL, P_TEXT,
};
use busbar_plugin_sdk::records::Records;
use busbar_ports::plane::core_carrier;
use tokio::io::{
    duplex, split, AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader, DuplexStream, ReadHalf,
    WriteHalf,
};
use tokio::sync::mpsc;
use tokio::time::timeout;

use super::carrier::{ChannelDriver, Demuxer, Events, Wire, Wires};
use super::{Attachment, ChannelMsg, ChannelReq, SessionSignals, UpstreamChannels};
use crate::plane_driver::port_channels::Demuxed;
use crate::plane_driver::port_intents::Namespace;
use crate::plugin_records::RecordsDenied;
use crate::upstreams::{ProgramPin, StdioCommand, UpstreamDef, UpstreamTls};

const WAIT: Duration = Duration::from_secs(3);
const SHORT: Duration = Duration::from_millis(60);
const INSTANCE: u64 = 7;
// The wire bit is literal so the regression runs before the additive SDK change.
const HOLD_FLAG: u32 = 4;

/// The far end of one wire.
struct Remote {
    stdin: BufReader<ReadHalf<DuplexStream>>,
    stdout: WriteHalf<DuplexStream>,
    gone: Arc<AtomicBool>,
}

impl Remote {
    async fn line(&mut self) -> String {
        let mut line = String::new();
        timeout(WAIT, self.stdin.read_line(&mut line))
            .await
            .expect("core wrote a line")
            .unwrap();
        line
    }

    async fn says(&mut self, text: &str) {
        self.stdout.write_all(text.as_bytes()).await.unwrap();
        self.stdout.write_all(b"\n").await.unwrap();
        self.stdout.flush().await.unwrap();
    }

    /// The child exits: both its ends close.
    fn exits(self) {
        drop(self);
    }

    async fn nothing_written(&mut self) -> bool {
        let mut line = String::new();
        timeout(SHORT, self.stdin.read_line(&mut line))
            .await
            .is_err()
    }
}

struct DropFlag(Arc<AtomicBool>);

impl Drop for DropFlag {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

struct FakeWires {
    remotes: mpsc::UnboundedSender<Remote>,
    opened: AtomicUsize,
    fail: AtomicBool,
}

impl Wires for FakeWires {
    fn open<'a>(
        &'a self,
        _upstream: &'a UpstreamDef,
        req: &'a ChannelReq<'a>,
    ) -> BoxFut<'a, Result<Wire, RecordsDenied>> {
        Box::pin(async move {
            self.opened.fetch_add(1, Ordering::SeqCst);
            if self.fail.load(Ordering::SeqCst) {
                return Err(RecordsDenied::Unavailable);
            }
            let (ours, theirs) = duplex(1 << 16);
            let (read, write) = split(ours);
            let (stdin, stdout) = split(theirs);
            let gone = Arc::new(AtomicBool::new(false));
            let _ = self.remotes.send(Remote {
                stdin: BufReader::new(stdin),
                stdout,
                gone: Arc::clone(&gone),
            });
            Ok(Wire {
                read: Box::new(read),
                write: (req.carrier == CARRIER_STDIO)
                    .then(|| Box::new(write) as Box<dyn tokio::io::AsyncWrite + Send + Unpin>),
                hold: Box::new(DropFlag(gone)),
            })
        })
    }
}

struct Script;

impl Demuxer for Script {
    fn demux(
        &self,
        _key: &str,
        message: &[u8],
        tail: &mut Vec<u8>,
    ) -> Result<Option<Demuxed>, busbar_ports::PortError> {
        if message == b"native-fault" {
            return Err(busbar_ports::PortError::Call(
                busbar_plugin_sdk::fail::CallError::Fault(
                    busbar_plugin_sdk::fail::FaultReason::BadInstance,
                ),
            ));
        }
        tail.clear();
        Ok(Self::route(message, tail))
    }
}

impl Script {
    fn route(message: &[u8], out: &mut Vec<u8>) -> Option<Demuxed> {
        let text = std::str::from_utf8(message).ok()?;
        let (head, tail) = text.split_once('|')?;
        let slot = |n: &str| n.parse::<u64>().unwrap();
        let (kind, rest) = head.split_at(1);
        match kind {
            "r" => Some(Demuxed {
                slot: slot(rest),
                flags: 0,
            }),
            "f" => Some(Demuxed {
                slot: slot(rest),
                flags: DX_FINAL,
            }),
            "o" => Some(Demuxed {
                slot: 0,
                flags: DX_OUTSTANDING,
            })
            .inspect(|_| out.extend_from_slice(tail.as_bytes())),
            "b" => Some(Demuxed {
                slot: 0,
                flags: DX_BROADCAST,
            })
            .inspect(|_| out.extend_from_slice(tail.as_bytes())),
            "s" => Some(Demuxed {
                slot: slot(rest),
                flags: DX_RESIGHT,
            }),
            _ => None,
        }
    }
}

/// One recorded signal: instance, key, subject, flags, payload.
type SignalRow = (u64, Vec<u8>, Option<[u8; 32]>, u32, Vec<u8>);

#[derive(Default)]
struct Signals(Mutex<Vec<SignalRow>>);

impl SessionSignals for Signals {
    fn signal_command(
        &self,
        instance: u64,
        authority: &super::authority::ChannelAuthority,
        key: &[u8],
        flags: u32,
        bytes: &[u8],
    ) -> u32 {
        if !authority.is_live() {
            return 0;
        }
        self.signal(instance, key, None, flags, bytes)
    }
    fn signal(
        &self,
        instance: u64,
        key: &[u8],
        subject: Option<[u8; 32]>,
        flags: u32,
        bytes: &[u8],
    ) -> u32 {
        self.0
            .lock()
            .unwrap()
            .push((instance, key.to_vec(), subject, flags, bytes.to_vec()));
        1
    }
}

#[derive(Default)]
struct Told {
    tripped: Mutex<Vec<String>>,
    resighted: Mutex<Vec<String>>,
}

impl Events for Told {
    fn tripped(&self, upstream: &str) {
        self.tripped.lock().unwrap().push(upstream.to_owned());
    }

    fn resight(&self, upstream: &str) {
        self.resighted.lock().unwrap().push(upstream.to_owned());
    }
}

struct Fixture {
    account: super::budget::InstanceBudget,
    authority: super::authority::ChannelAuthority,
    _admission: crate::plane_driver::request_admission::CommandAdmissionFixture,
    budget: super::budget::UnitBudget,
    driver: ChannelDriver,
    remotes: mpsc::UnboundedReceiver<Remote>,
    wires: Arc<FakeWires>,
    signals: Arc<Signals>,
    told: Arc<Told>,
    who: Namespace,
}

async fn fixture(upstream: Arc<UpstreamDef>) -> Fixture {
    let admission =
        crate::plane_driver::request_admission::CommandAdmissionFixture::new(upstream).await;
    let authority = super::authority::ChannelAuthority::new(admission.request.clone()).unwrap();
    let (tx, remotes) = mpsc::unbounded_channel();
    let wires = Arc::new(FakeWires {
        remotes: tx,
        opened: AtomicUsize::new(0),
        fail: AtomicBool::new(false),
    });
    let signals = Arc::new(Signals::default());
    let told = Arc::new(Told::default());
    let budget = super::budget::ChannelBudget::new().instance();
    let unit = budget.unit();
    let driver = ChannelDriver::new(
        INSTANCE,
        admission.caller.clone(),
        budget.clone(),
        Arc::clone(&wires) as Arc<dyn Wires>,
        Arc::new(Script),
        Arc::clone(&signals) as Arc<dyn SessionSignals>,
        Arc::clone(&told) as Arc<dyn Events>,
    );
    Fixture {
        account: budget,
        authority,
        _admission: admission,
        budget: unit,
        driver,
        remotes,
        wires,
        signals,
        told,
        who: Namespace {
            plugin: "plane-x".into(),
            name: "x".into(),
            instance: INSTANCE,
            slot: 0,
        },
    }
}

fn upstream(idle_s: u64) -> UpstreamDef {
    UpstreamDef {
        resource: None,
        allow_private: false,
        insecure_transport: None,
        name: "member".into(),
        url: None,
        command: Some(StdioCommand {
            argv: vec!["/bin/member".into()],
            env: Vec::new(),
            cwd: None,
            pin: ProgramPin::Unpinned,
            idle_s,
        }),
        tls: UpstreamTls {
            pin_spki: Vec::new(),
            client_identity: None,
            trust: None,
        },
        auth: None,
    }
}

fn req<'a>(
    budget: &'a super::budget::UnitBudget,
    command: &'a super::authority::ChannelAuthority,
    exchange: u32,
    key: &'a str,
    flags: u32,
) -> ChannelReq<'a> {
    ChannelReq {
        principal: None,
        budget,
        command: Some(command),
        exchange,
        carrier: CARRIER_STDIO,
        flags,
        framing: CH_FRAME_NDJSON,
        key,
        subject: None,
        head: Records::new(&[]),
    }
}

async fn attach(
    f: &Fixture,
    up: &UpstreamDef,
    r: ChannelReq<'_>,
) -> Result<Attachment, RecordsDenied> {
    let caller = f.who.caller();
    f.driver.attach(&caller, up, r).await
}

#[tokio::test]
async fn stdio_requires_the_same_live_admission_and_selected_definition_before_open() {
    let up = Arc::new(upstream(300));
    let f = fixture(up.clone()).await;
    let mut missing = req(&f.budget, &f.authority, 1, "k", 0);
    missing.command = None;
    assert!(matches!(
        attach(&f, &up, missing).await,
        Err(RecordsDenied::Invalid)
    ));
    let substitute = Arc::new(up.as_ref().clone());
    assert!(matches!(
        attach(&f, &substitute, req(&f.budget, &f.authority, 1, "k", 0)).await,
        Err(RecordsDenied::Invalid)
    ));
    let other =
        crate::plane_driver::request_admission::CommandAdmissionFixture::new(up.clone()).await;
    let foreign = super::authority::ChannelAuthority::new(other.request.clone()).unwrap();
    assert_ne!(
        f.authority, foreign,
        "same scalar unit and definition do not share an Open"
    );
    assert!(matches!(
        attach(&f, &up, req(&f.budget, &foreign, 1, "k", 0)).await,
        Err(RecordsDenied::Invalid)
    ));
    f._admission.request.context().retire();
    assert!(matches!(
        attach(&f, &up, req(&f.budget, &f.authority, 1, "k", 0)).await,
        Err(RecordsDenied::Invalid)
    ));
    assert_eq!(f.wires.opened.load(Ordering::SeqCst), 0);
}

async fn message(a: &mut Attachment) -> String {
    match timeout(WAIT, a.recv()).await.expect("a message") {
        Some(ChannelMsg::Message(bytes)) => String::from_utf8(bytes.to_vec()).unwrap(),
        Some(ChannelMsg::Ended) => "<ended>".to_owned(),
        Some(ChannelMsg::Piece { .. }) => "<piece>".to_owned(),
        None => "<none>".to_owned(),
    }
}

#[tokio::test]
async fn the_first_attach_of_a_generation_greets_and_the_next_waits_for_its_ready() {
    let up = Arc::new(upstream(300));
    let mut f = fixture(up.clone()).await;
    let mut a = attach(&f, &up, req(&f.budget, &f.authority, 1, "k", 0))
        .await
        .unwrap();
    assert!(a.greet, "the first attach runs the greeting");
    assert_eq!(a.generation, 1);
    let caller = f.who.caller();
    let mut waiting = f
        .driver
        .attach(&caller, &up, req(&f.budget, &f.authority, 2, "k", 0));
    assert!(
        timeout(SHORT, &mut waiting).await.is_err(),
        "no other session is released before CH_READY"
    );
    a.ready(b"caps").unwrap();
    let b = timeout(WAIT, waiting).await.unwrap().unwrap();
    assert!(!b.greet);
    assert_eq!(&*b.ready_tail, b"caps");
    assert_eq!(
        (b.generation, a.generation),
        (1, 1),
        "one child serves both"
    );
    assert_ne!(a.slot, b.slot);
    assert!(f.remotes.try_recv().is_ok(), "one child was spawned");
    assert!(f.remotes.try_recv().is_err());
    assert_eq!(f.wires.opened.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_greeter_that_leaves_without_ready_hands_the_greeting_to_the_next() {
    let up = Arc::new(upstream(300));
    let f = fixture(up.clone()).await;
    let a = attach(&f, &up, req(&f.budget, &f.authority, 1, "k", 0))
        .await
        .unwrap();
    let caller = f.who.caller();
    let mut waiting = f
        .driver
        .attach(&caller, &up, req(&f.budget, &f.authority, 2, "k", 0));
    assert!(timeout(SHORT, &mut waiting).await.is_err());
    drop(a);
    let b = timeout(WAIT, waiting).await.unwrap().unwrap();
    assert!(b.greet, "it never readied, so the next session greets");
    assert_eq!(b.generation, 1);
}

#[tokio::test]
async fn messages_are_written_framed_and_a_final_reply_releases_the_next_serial_ask() {
    let up = Arc::new(upstream(300));
    let mut f = fixture(up.clone()).await;
    let mut a = attach(&f, &up, req(&f.budget, &f.authority, 1, "k", CH_SERIAL))
        .await
        .unwrap();
    a.ready(b"").unwrap();
    let mut b = attach(&f, &up, req(&f.budget, &f.authority, 2, "k", CH_SERIAL))
        .await
        .unwrap();
    let mut child = timeout(WAIT, f.remotes.recv())
        .await
        .expect("the fake wire opened")
        .expect("the fake wire sent a remote");
    a.send(b"ask-a", true).await.unwrap();
    b.send(b"ask-b", true).await.unwrap();
    assert_eq!(
        child.line().await,
        "ask-a\n",
        "an NDJSON write ends in one newline"
    );
    assert!(child.nothing_written().await, "b waits behind a's ask");
    child.says(&format!("f{}|reply-a", a.slot)).await;
    assert_eq!(message(&mut a).await, format!("f{}|reply-a", a.slot));
    assert_eq!(child.line().await, "ask-b\n", "the final reply released b");
    child.says(&format!("r{}|reply-b", b.slot)).await;
    assert_eq!(message(&mut b).await, format!("r{}|reply-b", b.slot));
}

#[tokio::test]
async fn a_message_that_is_not_an_ask_is_written_at_once_even_behind_a_serial_ask() {
    let up = Arc::new(upstream(300));
    let mut f = fixture(up.clone()).await;
    let mut a = attach(&f, &up, req(&f.budget, &f.authority, 1, "k", CH_SERIAL))
        .await
        .unwrap();
    a.ready(b"").unwrap();
    let mut b = attach(&f, &up, req(&f.budget, &f.authority, 2, "k", CH_SERIAL))
        .await
        .unwrap();
    let mut child = timeout(WAIT, f.remotes.recv())
        .await
        .expect("the fake wire opened")
        .expect("the fake wire sent a remote");
    a.send(b"ask-a", true).await.unwrap();
    assert_eq!(child.line().await, "ask-a\n");
    b.send(b"answer-to-the-members-own-ask", false)
        .await
        .unwrap();
    assert_eq!(child.line().await, "answer-to-the-members-own-ask\n");
}

#[tokio::test]
async fn an_unbidden_message_goes_to_the_head_of_the_ask_line_and_leaves_its_ask_open() {
    let up = Arc::new(upstream(300));
    let mut f = fixture(up.clone()).await;
    let mut a = attach(&f, &up, req(&f.budget, &f.authority, 1, "k", CH_SERIAL))
        .await
        .unwrap();
    a.ready(b"").unwrap();
    let mut child = timeout(WAIT, f.remotes.recv())
        .await
        .expect("the fake wire opened")
        .expect("the fake wire sent a remote");
    a.send(b"ask-a", true).await.unwrap();
    assert_eq!(child.line().await, "ask-a\n");
    child.says("o|fallback-not-used").await;
    assert_eq!(message(&mut a).await, "o|fallback-not-used");
    child.says(&format!("f{}|done", a.slot)).await;
    assert_eq!(
        message(&mut a).await,
        format!("f{}|done", a.slot),
        "its ask was still open"
    );
}

/// The sum of the counter `name` in the real recorder's snapshot (the driver counts on its own tasks, so a thread-local recorder cannot see it).
fn dropped_total(name: &str) -> f64 {
    crate::snapshot::init_for_test(Duration::from_secs(3600));
    crate::snapshot::snapshot()
        .expect("the actual recorder is installed")
        .iter()
        .flat_map(|family| &family.samples)
        .filter(|sample| sample.name == name)
        .map(|sample| {
            sample
                .value
                .parse::<f64>()
                .expect("a numeric metric sample")
        })
        .sum()
}

#[tokio::test]
async fn an_unbidden_message_with_no_ask_open_writes_the_planes_fallback_or_is_counted() {
    let up = Arc::new(upstream(300));
    let mut f = fixture(up.clone()).await;
    let mut a = attach(&f, &up, req(&f.budget, &f.authority, 1, "k", 0))
        .await
        .unwrap();
    a.ready(b"").unwrap();
    let mut child = timeout(WAIT, f.remotes.recv())
        .await
        .expect("the fake wire opened")
        .expect("the fake wire sent a remote");
    child.says("o|{\"error\":\"no\"}").await;
    assert_eq!(
        child.line().await,
        "{\"error\":\"no\"}\n",
        "the fallback, framed"
    );
    let before = dropped_total(crate::snapshot::PLANE_CHANNEL_UNATTRIBUTED_TOTAL);
    child.says("o|").await;
    for _ in 0..100 {
        if dropped_total(crate::snapshot::PLANE_CHANNEL_UNATTRIBUTED_TOTAL) > before {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        dropped_total(crate::snapshot::PLANE_CHANNEL_UNATTRIBUTED_TOTAL) - before,
        1.0,
        "no fallback: dropped and counted"
    );
}

#[tokio::test]
async fn an_http_broadcast_preserves_the_key_and_channels_subject() {
    let up = Arc::new(upstream(300));
    let mut f = fixture(up.clone()).await;
    let subject = [9u8; 32];
    let mut r = req(&f.budget, &f.authority, 1, "k", CH_PER_CALLER);
    r.carrier = core_carrier::HTTP;
    r.subject = Some(subject);
    let mut a = attach(&f, &up, r).await.unwrap();
    a.ready(b"").unwrap();
    let mut child = timeout(WAIT, f.remotes.recv())
        .await
        .expect("the fake wire opened")
        .expect("the fake wire sent a remote");
    child.says("b|resources/updated").await;
    for _ in 0..100 {
        if !f.signals.0.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let seen = f.signals.0.lock().unwrap().clone();
    assert_eq!(
        seen,
        [(
            INSTANCE,
            b"resources/updated".to_vec(),
            Some(subject),
            P_SIGNAL | P_TEXT,
            b"b|resources/updated".to_vec()
        )]
    );
}

#[tokio::test]
async fn command_signals_cannot_cross_an_admission_or_reach_legacy_wildcards() {
    use super::signals::SignalRegistry;
    let up = Arc::new(upstream(300));
    let a = crate::plane_driver::request_admission::CommandAdmissionFixture::new(up.clone()).await;
    let b = crate::plane_driver::request_admission::CommandAdmissionFixture::new(up).await;
    let a_scope = super::authority::ChannelAuthority::new(a.request.clone()).unwrap();
    let b_scope = super::authority::ChannelAuthority::new(b.request.clone()).unwrap();
    let registry = SignalRegistry::new();
    let (a_tx, mut a_rx) = mpsc::channel(1);
    let (b_tx, mut b_rx) = mpsc::channel(1);
    let (old_tx, mut old_rx) = mpsc::channel(1);
    let a_member = registry
        .register_command(INSTANCE, &a_scope, b"same", a_tx)
        .unwrap();
    let _b_member = registry
        .register_command(INSTANCE, &b_scope, b"same", b_tx)
        .unwrap();
    let _old_member = registry.register(INSTANCE, b"same", None, old_tx);
    assert_eq!(
        registry.signal_command(INSTANCE, &a_scope, b"same", P_SIGNAL, b"one"),
        1
    );
    assert_eq!(&*a_rx.try_recv().unwrap().bytes, b"one");
    assert!(b_rx.try_recv().is_err());
    assert!(old_rx.try_recv().is_err());
    drop(a_member);
    assert_eq!(
        registry.signal_command(INSTANCE, &a_scope, b"same", P_SIGNAL, b"late"),
        0
    );
    b.request.context().retire();
    assert_eq!(
        registry.signal_command(INSTANCE, &b_scope, b"same", P_SIGNAL, b"stale"),
        0
    );
    assert!(b_rx.try_recv().is_err());
}

/// Cost of one command-channel signal: 1,000 sessions, then 1 session, registered under one admission and
/// one key; 100,000 `signal_command` calls each, each timed alone. Prints the median and the p99 per call.
#[tokio::test]
#[ignore = "cost measurement: run explicitly on the build machine, before and after a signal-table change"]
async fn command_signal_cost() {
    use super::signals::SignalRegistry;
    const CALLS: usize = 100_000;
    let up = Arc::new(upstream(300));
    let admission = crate::plane_driver::request_admission::CommandAdmissionFixture::new(up).await;
    let authority = super::authority::ChannelAuthority::new(admission.request.clone()).unwrap();
    for sessions in [1_000_usize, 1] {
        let registry = SignalRegistry::new();
        let mut held = Vec::with_capacity(sessions);
        for _ in 0..sessions {
            let (tx, rx) = mpsc::channel(1);
            let member = registry
                .register_command(INSTANCE, &authority, b"cost", tx)
                .unwrap();
            held.push((member, rx));
        }
        let mut each = Vec::with_capacity(CALLS);
        let mut reached = 0u64;
        for _ in 0..CALLS {
            let start = Instant::now();
            let n = registry.signal_command(INSTANCE, &authority, b"cost", P_SIGNAL, b"tick");
            each.push(start.elapsed());
            reached += u64::from(n);
        }
        each.sort();
        eprintln!(
            "command_signal_cost: {sessions} sessions, {CALLS} calls: median {:?}, p99 {:?}, accepted {reached}, dropped {}",
            each[CALLS / 2],
            each[CALLS * 99 / 100],
            registry.dropped()
        );
        assert_eq!(reached, sessions as u64);
    }
}

#[tokio::test]
async fn a_resight_flag_asks_for_a_sighting_of_the_upstream() {
    let up = Arc::new(upstream(300));
    let mut f = fixture(up.clone()).await;
    let mut a = attach(&f, &up, req(&f.budget, &f.authority, 1, "k", 0))
        .await
        .unwrap();
    a.ready(b"").unwrap();
    let mut child = f.remotes.recv().await.unwrap();
    child.says(&format!("s{}|changed", a.slot)).await;
    assert_eq!(message(&mut a).await, format!("s{}|changed", a.slot));
    assert_eq!(*f.told.resighted.lock().unwrap(), ["member"]);
}

#[tokio::test]
async fn a_message_with_no_demux_is_dropped_and_the_next_still_arrives() {
    let up = Arc::new(upstream(300));
    let mut f = fixture(up.clone()).await;
    let mut a = attach(&f, &up, req(&f.budget, &f.authority, 1, "k", 0))
        .await
        .unwrap();
    a.ready(b"").unwrap();
    let mut child = f.remotes.recv().await.unwrap();
    child.says("noise").await;
    child.says(&format!("r{}|real", a.slot)).await;
    assert_eq!(message(&mut a).await, format!("r{}|real", a.slot));
}

#[tokio::test]
async fn native_demux_fault_ends_the_generation_instead_of_becoming_drop() {
    let up = Arc::new(upstream(300));
    let mut f = fixture(up.clone()).await;
    let mut a = attach(&f, &up, req(&f.budget, &f.authority, 1, "k", 0))
        .await
        .unwrap();
    a.ready(b"").unwrap();
    let mut child = f.remotes.recv().await.unwrap();
    child.says("native-fault").await;
    assert_eq!(message(&mut a).await, "<ended>");
    assert!(a.send(b"late", false).await.is_err());
    assert!(f.signals.0.lock().unwrap().is_empty());
    assert!(f.told.resighted.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_child_that_exits_ends_the_generation_for_every_session_and_the_next_attach_respawns_after_100_ms(
) {
    let up = Arc::new(upstream(300));
    let mut f = fixture(up.clone()).await;
    let mut a = attach(&f, &up, req(&f.budget, &f.authority, 1, "k", 0))
        .await
        .unwrap();
    a.ready(b"").unwrap();
    let mut b = attach(&f, &up, req(&f.budget, &f.authority, 2, "k", 0))
        .await
        .unwrap();
    let child = f.remotes.recv().await.unwrap();
    let gone = Arc::clone(&child.gone);
    child.exits();
    assert_eq!(message(&mut a).await, "<ended>");
    assert_eq!(message(&mut b).await, "<ended>");
    for _ in 0..100 {
        if gone.load(Ordering::SeqCst) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        gone.load(Ordering::SeqCst),
        "the ended generation's wire was dropped (the child is killed)"
    );
    let started = Instant::now();
    let c = attach(&f, &up, req(&f.budget, &f.authority, 3, "k", 0))
        .await
        .unwrap();
    assert!(c.greet, "a new generation greets again");
    assert_eq!(c.generation, 2);
    assert!(
        started.elapsed() >= Duration::from_millis(80),
        "the first respawn waits 100 ms"
    );
    assert!(f.remotes.try_recv().is_ok());
}

#[tokio::test]
async fn generation_end_joins_a_blocked_writer_before_notifying_attachments() {
    let up = Arc::new(upstream(300));
    let mut f = fixture(up.clone()).await;
    let mut a = attach(&f, &up, req(&f.budget, &f.authority, 1, "k", 0))
        .await
        .unwrap();
    a.ready(b"").unwrap();
    let mut child = f.remotes.recv().await.unwrap();
    // Exceeds the wire's 64 KiB capacity while staying within general (non-protected) output.
    let bytes = vec![b'x'; 1 << 20];
    a.send(&bytes, false).await.unwrap();
    let mut first = [0; 1];
    child.stdin.read_exact(&mut first).await.unwrap();
    assert_eq!(first, [b'x']);
    assert_eq!(f.budget.used().messages, 1);
    child.exits();
    assert_eq!(message(&mut a).await, "<ended>");
    assert_eq!(
        f.budget.used().messages,
        0,
        "end notification follows writer destruction"
    );
    assert_eq!(f.budget.used().bytes, 0);
}

#[tokio::test]
async fn the_fifth_end_inside_a_minute_trips_the_channel_and_audits_it_once() {
    let up = Arc::new(upstream(300));
    let mut f = fixture(up.clone()).await;
    for end in 1..=5 {
        let mut a = attach(&f, &up, req(&f.budget, &f.authority, 1, "k", 0))
            .await
            .unwrap();
        a.ready(b"").unwrap();
        let child = f.remotes.recv().await.unwrap();
        child.exits();
        assert_eq!(message(&mut a).await, "<ended>", "end {end}");
        // The generation is recorded as ended before the next attach looks.
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    assert!(matches!(
        attach(&f, &up, req(&f.budget, &f.authority, 1, "k", 0)).await,
        Err(RecordsDenied::Unavailable)
    ));
    assert_eq!(*f.told.tripped.lock().unwrap(), ["member"]);
    assert_eq!(
        f.wires.opened.load(Ordering::SeqCst),
        5,
        "a tripped channel spawns nothing"
    );
    f.driver.redeclared("member").await;
    let again = attach(&f, &up, req(&f.budget, &f.authority, 1, "k", 0))
        .await
        .unwrap();
    assert!(again.greet, "declared anew, the channel spawns again");
}

#[tokio::test]
async fn a_wire_that_cannot_open_is_unavailable_and_counts_as_an_end() {
    let up = Arc::new(upstream(300));
    let f = fixture(up.clone()).await;
    f.wires.fail.store(true, Ordering::SeqCst);
    for _ in 0..5 {
        assert!(matches!(
            attach(&f, &up, req(&f.budget, &f.authority, 1, "k", 0)).await,
            Err(RecordsDenied::Unavailable)
        ));
    }
    assert_eq!(
        *f.told.tripped.lock().unwrap(),
        ["member"],
        "the fifth failure trips"
    );
}

#[tokio::test]
async fn a_generation_nothing_is_attached_to_closes_after_the_idle_time_without_counting_as_an_end()
{
    let up = Arc::new(upstream(1));
    let mut f = fixture(up.clone()).await;
    let a = attach(&f, &up, req(&f.budget, &f.authority, 1, "k", 0))
        .await
        .unwrap();
    let child = f.remotes.recv().await.unwrap();
    drop(a);
    let started = Instant::now();
    while !child.gone.load(Ordering::SeqCst) {
        assert!(started.elapsed() < Duration::from_secs(5), "idle close");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let started = Instant::now();
    let b = attach(&f, &up, req(&f.budget, &f.authority, 2, "k", 0))
        .await
        .unwrap();
    assert_eq!(b.generation, 2);
    assert!(
        started.elapsed() < Duration::from_millis(80),
        "an idle close is not an end: no respawn delay"
    );
}

#[tokio::test]
async fn a_held_request_nothing_is_attached_to_closes_after_the_idle_time() {
    let up = Arc::new(upstream(1));
    let mut f = fixture(up.clone()).await;
    let mut r = req(&f.budget, &f.authority, 1, "k", 0);
    r.carrier = core_carrier::HTTP;
    r.framing = busbar_plugin_sdk::plane::CH_FRAME_SSE;
    let a = attach(&f, &up, r).await.unwrap();
    let held = f.remotes.recv().await.unwrap();
    drop(a);
    let started = Instant::now();
    while !held.gone.load(Ordering::SeqCst) {
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "a held request with nothing attached closes at the idle time"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let mut r = req(&f.budget, &f.authority, 2, "k", 0);
    r.carrier = core_carrier::HTTP;
    r.framing = busbar_plugin_sdk::plane::CH_FRAME_SSE;
    let b = attach(&f, &up, r).await.unwrap();
    assert!(
        b.generation > 1,
        "the next attach opens a fresh held request"
    );
}

#[tokio::test]
async fn a_held_request_with_an_attachment_stays_open_past_the_idle_time() {
    let up = Arc::new(upstream(1));
    let mut f = fixture(up.clone()).await;
    let mut r = req(&f.budget, &f.authority, 1, "k", 0);
    r.carrier = core_carrier::HTTP;
    let a = attach(&f, &up, r).await.unwrap();
    let held = f.remotes.recv().await.unwrap();
    tokio::time::sleep(Duration::from_millis(2_500)).await;
    assert!(
        !held.gone.load(Ordering::SeqCst),
        "an attached held request is not idle"
    );
    drop(a);
}

#[tokio::test]
async fn a_per_caller_channel_is_one_generation_per_subject() {
    let up = Arc::new(upstream(300));
    let mut f = fixture(up.clone()).await;
    let with = |subject: u8| {
        let mut r = req(&f.budget, &f.authority, 1, "k", CH_PER_CALLER);
        r.subject = Some([subject; 32]);
        r
    };
    let a = attach(&f, &up, with(1)).await.unwrap();
    let b = attach(&f, &up, with(2)).await.unwrap();
    assert!(a.greet && b.greet, "each subject's channel greets");
    assert!(f.remotes.try_recv().is_ok() && f.remotes.try_recv().is_ok());
    let c = attach(&f, &up, with(1));
    let mut c = Box::pin(c);
    assert!(
        timeout(SHORT, &mut c).await.is_err(),
        "the same subject shares the first channel and waits for its greeting"
    );
}

#[tokio::test]
async fn a_request_core_cannot_serve_is_invalid() {
    let up = Arc::new(upstream(300));
    let f = fixture(up.clone()).await;
    let mut framing = req(&f.budget, &f.authority, 1, "k", 0);
    framing.framing = 9;
    let mut carrier = req(&f.budget, &f.authority, 1, "k", 0);
    carrier.carrier = 99;
    let no_subject = req(&f.budget, &f.authority, 1, "k", CH_PER_CALLER);
    let long = "x".repeat(129);
    let mut other = f.who.clone();
    other.instance = INSTANCE + 1;
    for bad in [
        framing,
        carrier,
        no_subject,
        req(&f.budget, &f.authority, 1, &long, 0),
    ] {
        assert!(matches!(
            attach(&f, &up, bad).await,
            Err(RecordsDenied::Invalid)
        ));
    }
    let caller = other.caller();
    assert!(
        matches!(
            f.driver
                .attach(&caller, &up, req(&f.budget, &f.authority, 1, "k", 0))
                .await,
            Err(RecordsDenied::Invalid)
        ),
        "another plane instance's driver is not this one"
    );
    assert_eq!(f.wires.opened.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_held_request_streams_in_and_takes_no_writes() {
    let up = Arc::new(upstream(300));
    let mut f = fixture(up.clone()).await;
    let mut r = req(&f.budget, &f.authority, 1, "k", 0);
    r.carrier = core_carrier::HTTP;
    r.framing = busbar_plugin_sdk::plane::CH_FRAME_SSE;
    let mut a = attach(&f, &up, r).await.unwrap();
    a.ready(b"").unwrap();
    let mut held = f.remotes.recv().await.unwrap();
    held.stdout
        .write_all(b"event: endpoint\ndata: /m?s=1\n\n")
        .await
        .unwrap();
    held.stdout
        .write_all(format!("data: r{}|x\n\n", a.slot).as_bytes())
        .await
        .unwrap();
    assert_eq!(
        message(&mut a).await,
        format!("r{}|x", a.slot),
        "the endpoint event had no DEMUX"
    );
    tokio::time::sleep(SHORT).await;
    assert!(
        a.send(b"x", false).await.is_err(),
        "a held GET has nothing to write to"
    );
}

#[tokio::test]
async fn sequential_held_requests_reuse_channel_capacity() {
    let up = Arc::new(upstream(300));
    let mut f = fixture(up.clone()).await;
    let mut previous = 0;
    for n in 0..66 {
        let key = if n == 65 {
            "held-0".to_owned()
        } else {
            format!("held-{n}")
        };
        let mut request = req(&f.budget, &f.authority, n + 1, &key, 0);
        request.carrier = core_carrier::HTTP;
        let attached = attach(&f, &up, request).await.unwrap();
        assert!(attached.generation > previous);
        previous = attached.generation;
        let remote = f.remotes.recv().await.unwrap();
        let ended = remote.gone.clone();
        drop(remote);
        drop(attached);
        timeout(WAIT, async {
            while !ended.load(Ordering::Acquire) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }
}

#[tokio::test]
async fn holds_wait_for_the_first_message_without_slots_or_greeting_and_reopen_on_eof() {
    let up = Arc::new(upstream(300));
    let mut f = fixture(up.clone()).await;
    let mut request = req(&f.budget, &f.authority, 10, "member", HOLD_FLAG);
    request.carrier = core_carrier::HTTP;
    let caller = f.who.caller();
    let pending = f.driver.attach(&caller, &up, request);
    tokio::pin!(pending);
    let mut remote = tokio::select! {
        result = &mut pending => panic!("hold completed before any inbound frame: {}", result.is_ok()),
        remote = f.remotes.recv() => remote.unwrap(),
    };
    assert!(timeout(SHORT, &mut pending).await.is_err());
    remote.says("b|member-list").await;
    let mut held = timeout(WAIT, &mut pending).await.unwrap().unwrap();
    assert_eq!(held.slot, 0);
    assert!(!held.greet);
    assert!(matches!(
        held.send(b"write", false).await,
        Err(RecordsDenied::Invalid)
    ));
    assert!(matches!(held.ready(b"greet"), Err(RecordsDenied::Invalid)));
    let mut request = req(&f.budget, &f.authority, 11, "member", HOLD_FLAG);
    request.carrier = core_carrier::HTTP;
    let second = timeout(SHORT, f.driver.attach(&caller, &up, request))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(held.generation, second.generation);
    assert_eq!(f.wires.opened.load(Ordering::SeqCst), 1);
    remote.exits();
    let mut reopened = timeout(WAIT, f.remotes.recv()).await.unwrap().unwrap();
    reopened.says("b|member-list").await;
    assert!(
        timeout(SHORT, held.recv()).await.is_err(),
        "a clean EOF never sends P_ERROR"
    );
    f.wires.fail.store(true, Ordering::SeqCst);
    reopened.exits();
    assert!(matches!(
        timeout(WAIT, held.recv()).await.unwrap(),
        Some(ChannelMsg::Ended)
    ));
}

#[tokio::test]
async fn participant_and_hold_share_serial_policy_in_both_orders() {
    for hold_first in [false, true] {
        let up = Arc::new(upstream(300));
        let mut f = fixture(up.clone()).await;
        let first_flags = CH_SERIAL | if hold_first { HOLD_FLAG } else { 0 };
        let mut request = req(&f.budget, &f.authority, 1, "member", first_flags);
        request.carrier = core_carrier::HTTP;
        let caller = f.who.caller();
        if !hold_first {
            let mut first = f.driver.attach(&caller, &up, request).await.unwrap();
            first.ready(&[]).unwrap();
            let mut remote = f.remotes.recv().await.unwrap();
            remote.says("ack").await;
            let mut request = req(&f.budget, &f.authority, 2, "member", CH_SERIAL | HOLD_FLAG);
            request.carrier = core_carrier::HTTP;
            let second = timeout(WAIT, f.driver.attach(&caller, &up, request))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(first.generation, second.generation);
            assert_eq!(second.slot, 0);
            continue;
        }
        let pending = f.driver.attach(&caller, &up, request);
        tokio::pin!(pending);
        let mut remote = tokio::select! {
            result = &mut pending => panic!("premature hold result: {}", result.is_ok()),
            remote = f.remotes.recv() => remote.unwrap(),
        };
        remote.says("ack").await;
        let first = timeout(WAIT, &mut pending).await.unwrap().unwrap();
        let mut request = req(&f.budget, &f.authority, 2, "member", CH_SERIAL);
        request.carrier = core_carrier::HTTP;
        let second = timeout(WAIT, f.driver.attach(&caller, &up, request))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(first.generation, second.generation);
        assert_ne!(second.slot, 0);
        assert!(second.greet);
    }
}

#[tokio::test]
async fn exhausted_watch_storage_refuses_only_the_new_hold_and_promotion_is_sticky() {
    let up = Arc::new(upstream(300));
    let mut f = fixture(up.clone()).await;
    f.account.watch_limits(8, 0);
    let caller = f.who.caller();
    let mut request = req(&f.budget, &f.authority, 1, "member", 0);
    request.carrier = core_carrier::HTTP;
    let mut participant = f.driver.attach(&caller, &up, request).await.unwrap();
    participant.ready(&[]).unwrap();
    let mut remote = f.remotes.recv().await.unwrap();
    remote.says("ack").await;
    let mut request = req(&f.budget, &f.authority, 2, "member", HOLD_FLAG);
    request.carrier = core_carrier::HTTP;
    assert!(f.driver.attach(&caller, &up, request).await.is_err());
    remote
        .says(&format!("r{}|still-live", participant.slot))
        .await;
    assert!(matches!(
        timeout(WAIT, participant.recv()).await.unwrap(),
        Some(ChannelMsg::Message(_))
    ));
    f.account.watch_limits(8, 16 << 20);
    let mut request = req(&f.budget, &f.authority, 2, "member", HOLD_FLAG);
    request.carrier = core_carrier::HTTP;
    let held = f.driver.attach(&caller, &up, request).await.unwrap();
    assert_eq!(held.generation, participant.generation);
    drop(held);
    // Rejoin spends no second line or promotion charge; the participant keeps the promoted generation.
    let mut request = req(&f.budget, &f.authority, 3, "member", HOLD_FLAG);
    request.carrier = core_carrier::HTTP;
    let held = f.driver.attach(&caller, &up, request).await.unwrap();
    assert_eq!(held.generation, participant.generation);
    assert_eq!(f.wires.opened.load(Ordering::SeqCst), 1);
}

#[cfg(not(target_env = "msvc"))]
#[path = "carrier_perf_tests.rs"]
mod perf;

/// PT2B review #10: a held stream the member answers and closes at once is reopened under the respawn pacing (an
/// end inside the short-stream bound counts), and held off after TRIP_AT ends in the window: its holds get the end
/// (the plane is told P_ERROR and backs off). Never a reopen every 100 ms for ever.
#[tokio::test]
async fn a_held_stream_that_ends_at_once_is_reopened_under_the_backoff_then_held_off() {
    let up = Arc::new(upstream(300));
    let mut f = fixture(up.clone()).await;
    let mut request = req(&f.budget, &f.authority, 1, "member", HOLD_FLAG);
    request.carrier = core_carrier::HTTP;
    let caller = f.who.caller();
    let pending = f.driver.attach(&caller, &up, request);
    tokio::pin!(pending);
    let mut first = tokio::select! {
        result = &mut pending => panic!("hold completed before any inbound frame: {}", result.is_ok()),
        remote = f.remotes.recv() => remote.unwrap(),
    };
    first.says("ack").await;
    let mut held = timeout(WAIT, &mut pending).await.unwrap().unwrap();
    first.exits();
    let until = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut reopened = 0usize;
    let ended = loop {
        tokio::select! {
            message = held.recv() => break message,
            remote = f.remotes.recv() => {
                reopened += 1;
                remote.unwrap().exits();
            }
            () = tokio::time::sleep_until(until) => break None,
        }
    };
    assert!(
        matches!(ended, Some(ChannelMsg::Ended)),
        "a stream that ends at once is held off, not reopened for ever (reopened {reopened} times in 5 s)"
    );
    assert!(
        reopened < super::respawn::TRIP_AT,
        "reopens are paced 100 ms doubling and stop at the hold-off: {reopened}"
    );
}

#[tokio::test(start_paused = true)]
async fn caller_held_credentials_end_at_the_sixty_second_reauth_bound() {
    let up = Arc::new(upstream(300));
    let mut f = fixture(up.clone()).await;
    let mut r = req(&f.budget, &f.authority, 1, "caller", CH_PER_CALLER);
    r.carrier = core_carrier::HTTP;
    r.subject = Some(busbar_contract::crypto::sha256(b"alice"));
    let mut caller = attach(&f, &up, r).await.unwrap();
    let remote = f.remotes.recv().await.unwrap();
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(59)).await;
    tokio::task::yield_now().await;
    assert!(!remote.gone.load(Ordering::SeqCst));
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(
        matches!(
            timeout(Duration::from_millis(1), caller.recv()).await,
            Ok(Some(ChannelMsg::Ended))
        ),
        "the exact deadline allows task cleanup, not another polling interval"
    );
    assert!(
        remote.gone.load(Ordering::SeqCst),
        "an active caller cannot extend a presented credential past reauth"
    );

    let mut r = req(&f.budget, &f.authority, 2, "shared", 0);
    r.carrier = core_carrier::HTTP;
    let shared = attach(&f, &up, r).await.unwrap();
    let remote = f.remotes.recv().await.unwrap();
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_secs(61)).await;
    tokio::task::yield_now().await;
    assert!(
        !remote.gone.load(Ordering::SeqCst),
        "shared bindings do not inherit caller credential expiry"
    );
    drop(shared);
}

#[tokio::test]
async fn a_per_caller_hold_cannot_use_only_an_anonymous_or_forged_scope() {
    let up = Arc::new(upstream(300));
    let f = fixture(up.clone()).await;
    let mut r = req(
        &f.budget,
        &f.authority,
        1,
        "caller",
        CH_PER_CALLER | busbar_plugin_sdk::plane::CH_WATCH,
    );
    r.carrier = core_carrier::HTTP;
    r.subject = Some([9; 32]);
    assert!(
        matches!(
            timeout(SHORT, attach(&f, &up, r)).await,
            Ok(Err(RecordsDenied::Invalid))
        ),
        "the channel scope cannot substitute for a verified principal"
    );
    assert_eq!(f.wires.opened.load(Ordering::SeqCst), 0);
}

// ---- PD-LIM2TA: the channel key bound (carrier MAX_KEY) at and over its boundary ----

#[tokio::test]
async fn lim_max_key_carrier_at_limit_accepted() {
    let up = Arc::new(upstream(300));
    let f = fixture(up.clone()).await;
    let key = "x".repeat(super::carrier::MAX_KEY);
    let a = attach(&f, &up, req(&f.budget, &f.authority, 1, &key, 0))
        .await
        .expect("a channel key of MAX_KEY bytes attaches");
    assert!(a.greet, "the attach opened its generation");
    assert_eq!(f.wires.opened.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn lim_max_key_carrier_over_limit_refused() {
    let up = Arc::new(upstream(300));
    let f = fixture(up.clone()).await;
    let key = "x".repeat(super::carrier::MAX_KEY + 1);
    assert!(
        matches!(
            attach(&f, &up, req(&f.budget, &f.authority, 1, &key, 0)).await,
            Err(RecordsDenied::Invalid)
        ),
        "a channel key one byte over MAX_KEY is invalid"
    );
    assert_eq!(
        f.wires.opened.load(Ordering::SeqCst),
        0,
        "and nothing is opened"
    );
}

/// LIM-MAX_KEY (channels/carrier.rs): a channel key of exactly 128 bytes attaches; one of 129 bytes
/// is refused as invalid before any wire is opened.
#[tokio::test]
async fn max_key_in_carrier_admits_n_and_refuses_n_plus_one() {
    assert_eq!(super::carrier::MAX_KEY, 128);
    let up = Arc::new(upstream(300));
    let f = fixture(up.clone()).await;
    let over = "k".repeat(129);
    assert!(
        matches!(
            attach(&f, &up, req(&f.budget, &f.authority, 1, &over, 0)).await,
            Err(RecordsDenied::Invalid)
        ),
        "a 129-byte channel key is refused"
    );
    assert_eq!(
        f.wires.opened.load(Ordering::SeqCst),
        0,
        "the refused key opened no wire"
    );
    let fits = "k".repeat(128);
    let attached = attach(&f, &up, req(&f.budget, &f.authority, 2, &fits, 0)).await;
    assert!(
        attached.is_ok(),
        "a 128-byte channel key attaches: {:?}",
        attached.as_ref().err()
    );
}
