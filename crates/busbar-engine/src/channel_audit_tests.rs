// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Sessions under several signal keys, turns on a channel that carries one ask at a time, who opens a channel, and the
//! custody of what passes through one.

use super::*;

#[tokio::test]
async fn a_session_hears_every_key_it_listens_on_and_not_itself() {
    let hub = Arc::new(SignalHub::default());
    let keys = vec![b"one".to_vec(), b"two".to_vec()];
    let mut both = hub.register_all(keys, Some("alice"));
    for key in [&b"one"[..], b"two"] {
        hub.signal_from(0, key, (None, 0));
        let heard = both.recv().await.map(|(flags, key)| (flags, key.to_vec()));
        assert_eq!(heard, Some((p::P_SIGNAL, key.to_vec())));
    }
    hub.signal_from(0, b"one", (Some("alice"), both.id()));
    assert!(both.rx.try_recv().is_err(), "its own signal skips it");

    both.add(vec![b"three".to_vec(), b"one".to_vec()]);
    hub.signal_from(0, b"three", (None, 0));
    hub.signal_from(0, b"one", (None, 0));
    for key in [&b"three"[..], b"one"] {
        let heard = both.recv().await.map(|(_, key)| key.to_vec());
        assert_eq!(heard.as_deref(), Some(key));
    }
    assert!(both.rx.try_recv().is_err(), "one registration a key");
    drop(both);
    assert!(crate::lock_of(&hub.subs).is_empty());
}

fn entry(writer: std::sync::mpsc::SyncSender<SecureVec>) -> ChannelEntry {
    let (ready_tx, ready_rx) = watch::channel(Some(Ok(Vec::new())));
    let (first_tx, first_rx) = watch::channel(Some(Ok(())));
    ChannelEntry {
        generation: 1,
        framing: p::CH_FRAME_NDJSON,
        serial: true,
        writer: Some(writer),
        ready_tx,
        ready_rx,
        first_tx,
        first_rx,
        heard_first: true,
        greet_slot: None,
        next_slot: 0,
        watch_count: 0,
        waiters: 0,
        slots: HashMap::new(),
        turns: HashMap::new(),
        ask_line: VecDeque::new(),
        serial_sem: Arc::new(Semaphore::new(1)),
        child: None,
        dead: None,
    }
}

#[tokio::test]
async fn an_answered_ask_gives_its_turn_up_before_its_session_reads_the_answer() {
    let hub = Arc::new(ChannelHub::default());
    let key: ChanKey = ("up".into(), "k".into(), None);
    let (writer, _sent) = std::sync::mpsc::sync_channel(8);
    crate::lock_of(&hub.entries).insert(key.clone(), entry(writer));
    let attach = |exchange| {
        hub.with_entry(&key, 1, |e| {
            Attachment::from_entry(&hub, key.clone(), e, exchange, (false, false), Vec::new())
        })
        .expect("the entry")
    };
    let (mut first, mut second) = (attach(1), attach(2));
    first.send(p::MSG_ASK, b"{}").await.expect("its turn");
    let wait = std::time::Duration::from_millis(20);
    let early = tokio::time::timeout(wait, second.send(p::MSG_ASK, b"{}")).await;
    assert!(early.is_err(), "one ask at a time");

    let slot = first.slot;
    let tx = hub.with_entry(&key, 1, |e| e.slots.get(&slot).cloned());
    let tx = tx.flatten().expect("the first session's slot");
    hub.deliver_slot(&key, 1, slot, &tx, b"answer".to_vec(), true);
    let next = tokio::time::timeout(wait, second.send(p::MSG_ASK, b"{}")).await;
    assert_eq!(next, Ok(Ok(())), "the answer is queued, though never read");
}

fn wiped() -> usize {
    busbar_plugin_sdk::secure::wipe_counts().1
}

#[tokio::test]
async fn a_message_is_wiped_once_its_session_drops_it() {
    let hub = Arc::new(ChannelHub::default());
    let key: ChanKey = ("up".into(), "k".into(), None);
    let (writer, _sent) = std::sync::mpsc::sync_channel(8);
    crate::lock_of(&hub.entries).insert(key.clone(), entry(writer));
    let mut session = hub
        .with_entry(&key, 1, |e| {
            Attachment::from_entry(&hub, key.clone(), e, 1, (false, false), Vec::new())
        })
        .expect("the entry");
    let slot = session.slot;
    let tx = hub.with_entry(&key, 1, |e| e.slots.get(&slot).cloned());
    let tx = tx.flatten().expect("the session's slot");
    hub.deliver_slot(&key, 1, slot, &tx, b"answer".to_vec(), true);
    let message = session.recv().await.expect("a message");
    let before = wiped();
    drop(message);
    assert_eq!(wiped() - before, 1);
}

/// The first session on the channel `opened`, which it greets or not.
fn session_on(hub: &Arc<ChannelHub>, opened: ChannelEntry, greet: bool) -> Attachment {
    let key: ChanKey = ("up".into(), "k".into(), None);
    crate::lock_of(&hub.entries).insert(key.clone(), opened);
    hub.with_entry(&key, 1, |e| {
        Attachment::from_entry(hub, key.clone(), e, 1, (false, greet), Vec::new())
    })
    .expect("the entry")
}

#[test]
fn the_head_a_session_asks_its_channel_with_is_wiped() {
    let mut ask = stdio_ask(0);
    ask.head = b"x-api-key: sk-live".as_slice().into();
    let before = wiped();
    drop(ask);
    assert_eq!(wiped() - before, 1);
}

#[tokio::test]
async fn a_frame_its_child_never_read_is_wiped() {
    let hub = Arc::new(ChannelHub::default());
    let (writer, queued) = std::sync::mpsc::sync_channel(8);
    let mut session = session_on(&hub, entry(writer), false);
    session.send(0, b"{\"secret\":1}").await.expect("queued");
    let before = wiped();
    drop(queued);
    assert_eq!(wiped() - before, 1);
}

#[tokio::test]
async fn what_sessions_hear_is_wiped_once_the_last_of_them_drops_it() {
    let hub = Arc::new(SignalHub::default());
    let mut one = hub.register(b"topic".to_vec(), None);
    let mut two = hub.register(b"topic".to_vec(), None);
    hub.broadcast(b"topic", b"news", None);
    let first = one.recv().await.expect("a piece").1;
    let second = two.recv().await.expect("a piece").1;
    assert_eq!((&first[..], &second[..]), (&b"news"[..], &b"news"[..]));
    let before = wiped();
    drop(first);
    let early = wiped() - before;
    drop(second);
    assert_eq!((early, wiped() - before), (0, 1));
}

/// A session is cut once 64 MiB wait for it; one that reads is not, however much passes through it.
#[tokio::test]
async fn a_session_that_does_not_read_is_cut_at_64_mib() {
    let hub = Arc::new(ChannelHub::default());
    let (writer, _sent) = std::sync::mpsc::sync_channel(8);
    let mut session = session_on(&hub, entry(writer), false);
    let (key, slot) = (session.chan_key.clone(), session.slot);
    let tx = hub.with_entry(&key, 1, |e| e.slots.get(&slot).cloned());
    let tx = tx.flatten().expect("the session's slot");
    let deliver = || {
        let message = vec![b'x'; MAX_FRAME_BYTES];
        hub.deliver_slot(&key, 1, slot, &tx, message, false);
        hub.with_entry(&key, 1, |e| e.slots.contains_key(&slot)) == Some(true)
    };
    for _ in 0..20 {
        assert!(deliver(), "it reads what it is sent");
        assert!(session.recv().await.is_some());
    }
    let held = (0..20).take_while(|_| deliver()).count();
    assert_eq!(held, 16, "4 MiB each");
}

#[tokio::test]
async fn a_session_that_does_not_listen_is_kept_64_mib_of_what_it_is_told() {
    let hub = Arc::new(SignalHub::default());
    let mut slow = hub.register(b"topic".to_vec(), None);
    let news = vec![b'x'; MAX_FRAME_BYTES];
    for _ in 0..20 {
        hub.broadcast(b"topic", &news, None);
    }
    assert_eq!(hub.dropped.load(Ordering::Relaxed), 4, "4 MiB each");
    for _ in 0..16 {
        assert!(slow.recv().await.is_some());
    }
    hub.broadcast(b"topic", b"after", None);
    let heard = slow.recv().await.expect("it has room again").1;
    assert_eq!(&heard[..], b"after");
}

#[tokio::test]
async fn an_ask_its_child_is_not_sent_keeps_no_place_in_line() {
    let hub = Arc::new(ChannelHub::default());
    let (writer, _full) = std::sync::mpsc::sync_channel(0);
    let mut session = session_on(&hub, entry(writer), false);
    assert!(session.send(p::MSG_ASK, b"{}").await.is_err());
    let line = hub.with_entry(&session.chan_key, 1, |e| e.ask_line.len());
    assert_eq!(line, Some(0));
}

#[tokio::test]
async fn a_channel_takes_no_message_of_a_media_stream() {
    let hub = Arc::new(ChannelHub::default());
    let (writer, sent) = std::sync::mpsc::sync_channel(8);
    let mut session = session_on(&hub, entry(writer), false);
    for flags in [p::MSG_FLUSH, p::MSG_PACED] {
        assert!(session.send(flags, b"{}").await.is_err(), "flags {flags}");
    }
    assert!(sent.try_recv().is_err(), "nothing is written");
    assert_eq!(session.send(0, b"{}").await, Ok(()));
}

/// What a greeting is answered never passes the line, so its asks leave no place ahead of the callers'.
#[tokio::test]
async fn a_greeting_that_is_over_keeps_no_place_in_line() {
    let hub = Arc::new(ChannelHub::default());
    let (writer, _sent) = std::sync::mpsc::sync_channel(8);
    let mut greeter = session_on(&hub, entry(writer), true);
    greeter.send(p::MSG_ASK, b"{}").await.expect("its turn");
    greeter.mark_ready(b"");
    let state = |e: &mut ChannelEntry| (e.greet_slot, e.ask_line.len());
    let state = hub.with_entry(&greeter.chan_key, 1, state);
    assert_eq!(state, Some((None, 0)));
}

/// Why an upstream was not reached names its address: that is for the log, and the session is told less.
#[test]
fn a_session_is_not_told_the_address_its_channel_did_not_reach() {
    let closed = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let port = closed.local_addr().expect("address").port();
    drop(closed);
    let member = Member {
        scheme: "http".into(),
        host: "127.0.0.1".into(),
        port,
        authority: "upstream.example".into(),
        is_loopback: Some(true),
        accepts_plaintext: true,
        ..Member::default()
    };
    let ask = ChannelAsk {
        carrier: p::CARRIER_DEFAULT,
        ..stdio_ask(p::CH_WATCH)
    };
    let hub = Arc::new(ChannelHub::default());
    let attach = hub.attach(super::tests::fix1_runtime(), &member, &[], None, &ask);
    let told = complete(attach).expect("a runtime").map(drop);
    assert_eq!(told, Err("the upstream could not be reached".to_owned()));
}

#[test]
fn a_half_read_message_is_wiped_with_its_framer() {
    let mut framer = NdjsonFramer::default();
    let mut whole = Vec::new();
    framer.push(b"{\"half\":", &mut whole).expect("fits");
    assert!(whole.is_empty());
    let before = wiped();
    drop(framer);
    assert_eq!(wiped() - before, 1);
}

#[test]
fn a_half_read_event_is_wiped_with_its_framer() {
    let mut framer = SseFramer::default();
    let mut whole = Vec::new();
    framer.push(b"data: half\n", &mut whole).expect("fits");
    assert!(whole.is_empty());
    let before = wiped();
    drop(framer);
    assert_eq!(wiped() - before, 2, "its line buffer and its data so far");
}

#[test]
fn the_head_a_channel_is_opened_with_is_wiped() {
    let member = Member {
        scheme: "http".into(),
        host: "upstream.example".into(),
        port: 80,
        authority: "upstream.example".into(),
        is_loopback: Some(false),
        accepts_plaintext: true,
        ..Member::default()
    };
    let hub = Arc::new(ChannelHub::default());
    let runtime = super::tests::fix1_runtime();
    let wipes = |names: &[&str]| {
        let mut head = Reply::new();
        for name in names {
            head.put_pair(g::PAIR, name, b"sk-live").expect("fits");
        }
        let key: ChanKey = ("up".into(), "k".into(), None);
        let before = wiped();
        let spawned = hub.spawn_http(
            runtime.clone(),
            (key, 1, p::CH_FRAME_SSE),
            (&member, &[], head.as_bytes()),
        );
        assert!(spawned.is_err(), "refused, its headers read");
        wiped() - before
    };
    let (one, two) = (wipes(&["x-api-key"]), wipes(&["x-api-key", "x-goog-key"]));
    assert_eq!(two - one, 1, "each header value must wipe on drop");
}

/// A plane that routes a channel's message by its first byte: `?` to the ask still outstanding, a digit to that slot as
/// its final answer.
mod routing_plane {
    use busbar_plugin_sdk::fail::Fail;
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plane::{self as p, tag as pt, PlaneReq, Target};
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{Out, Writer as _};
    use busbar_plugin_sdk::types::{Bytes, Str};
    use busbar_plugin_sdk::Plane;

    pub struct Routing;

    impl Open for Routing {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(Self)
        }

        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }

        fn describe(d: &mut Describe<'_>) {
            d.methods(p::M_REQUEST | p::M_UPSTREAM | p::M_PIECE | p::M_END | p::M_DEMUX)
                .schema(r#"{"type":"object"}"#)
                .item_text(pt::D_ROOT_TERM, "routing");
        }
    }

    impl Plane for Routing {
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

        fn demux(
            &self,
            _h: &Host,
            _key: Str<'_>,
            message: Bytes<'_>,
            out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            let (to, flags) = match message.get().first().copied() {
                Some(b'?') => (0, p::DX_OUTSTANDING),
                Some(digit @ b'1'..=b'9') => (u64::from(digit - b'0'), p::DX_FINAL),
                _ => (0, 0),
            };
            let routed = p::DemuxRec {
                slot: to,
                flags,
                _r: 0,
            };
            out.put_pod(pt::DEMUX, &routed)?;
            Ok(())
        }
    }

    busbar_plugin_sdk::plugin!(Plane, Routing, name: "engine-routing-plane");
}

/// The child of a serial channel answers in turn: what it raises before it has answered an ask is that ask's, whose
/// session may have left, and not the next caller's.
#[test]
fn what_a_serial_child_raises_for_a_session_that_left_reaches_no_other() {
    let linked = busbar_host::Linked {
        alias: "engine-routing-plane",
        plugin: &routing_plane::PLUGIN,
    };
    let image = busbar_host::admit(linked, 0).expect("the plane is admitted");
    let accept = busbar_host::egress::Accept::default();
    let plane = Plane::open(&image, "routing", b"{}", None, accept).expect("the plane opens");
    let (hub, signals) = (Arc::new(ChannelHub::default()), SignalHub::default());
    let key: ChanKey = ("up".into(), "k".into(), None);
    let (writer, _sent) = std::sync::mpsc::sync_channel(8);
    crate::lock_of(&hub.entries).insert(key.clone(), entry(writer));
    let attach = |exchange| {
        hub.with_entry(&key, 1, |e| {
            Attachment::from_entry(&hub, key.clone(), e, exchange, (false, false), Vec::new())
        })
        .expect("the entry")
    };
    let raise = |line: &[u8]| {
        hub.dispatch_inbound(&plane, &signals, &key, 1, p::CH_FRAME_NDJSON, line.into());
    };
    let (mut first, mut second) = (attach(1), attach(2));
    assert_eq!((first.slot, second.slot), (1, 2));
    complete(async {
        first.send(p::MSG_ASK, b"{}").await.expect("its turn");
        drop(first);
        let sent = second.send(p::MSG_ASK, b"{}").await;
        assert_eq!(sent, Ok(()), "a session that left holds up no other");
    })
    .expect("a runtime");
    raise(b"?");
    assert!(second.rx.try_recv().is_err(), "raised for the first ask");
    raise(b"2");
    assert!(second.rx.try_recv().is_ok(), "its own answer");
    let line = hub.with_entry(&key, 1, |e| e.ask_line.len());
    assert_eq!(line, Some(0), "nothing asked before that answer is owed");
}

/// A member whose child echoes each line it is sent.
fn echoing() -> Member {
    Member {
        upstream: "up".into(),
        command: Some(busbar_config::StdioCommand {
            argv: vec!["/bin/cat".into()],
            cwd: None,
            env: Vec::new(),
        }),
        ..Member::default()
    }
}

fn stdio_ask(flags: u32) -> ChannelAsk {
    ChannelAsk {
        exchange: 1,
        carrier: p::CARRIER_STDIO,
        flags,
        framing: p::CH_FRAME_NDJSON,
        key: "k".into(),
        head: Vec::new().into(),
    }
}

/// A session that waits for a channel another one greets opens its own when that other leaves before the channel is ready.
#[test]
fn a_waiter_whose_greeter_left_opens_the_channel_itself() {
    let runtime = super::tests::fix1_runtime();
    let hub = Arc::new(ChannelHub::default());
    let key: ChanKey = ("up".into(), "k".into(), None);
    let (writer, _sent) = std::sync::mpsc::sync_channel(8);
    let mut greeted = entry(writer);
    let _ = greeted.ready_tx.send(None);
    (greeted.serial, greeted.greet_slot) = (false, Some(1));
    greeted.slots.insert(1, mpsc::channel(1).0);
    crate::lock_of(&hub.entries).insert(key.clone(), greeted);
    let (member, ask) = (echoing(), stdio_ask(0));
    let greeter_leaves = async {
        while hub.with_entry(&key, 1, |e| e.waiters) == Some(0) {
            tokio::task::yield_now().await;
        }
        hub.detach(&key, 1, 1, false);
    };
    let attach = hub.attach(runtime, &member, &[], None, &ask);
    let (attached, ()) =
        complete(async { tokio::join!(attach, greeter_leaves) }).expect("a runtime");
    let greets = attached.map(|session| session.greet);
    assert_eq!(greets, Ok(true), "it greets the channel it opened");
}

/// The first session on a channel a watcher opened can write to it, and what comes back is heard by both.
#[test]
fn a_session_writes_to_a_channel_a_watcher_opened() {
    let runtime = super::tests::fix1_runtime();
    let (hub, member) = (Arc::new(ChannelHub::default()), echoing());
    let (watching, asking) = (stdio_ask(p::CH_WATCH), stdio_ask(0));
    complete(async {
        let writes = async {
            let session = hub.attach(runtime.clone(), &member, &[], None, &asking);
            let mut session = session.await.expect("attached");
            session.send(0, b"{}").await.expect("it can write");
            let due = std::time::Duration::from_secs(5);
            let echo = tokio::time::timeout(due, session.recv()).await;
            (session, echo.expect("an echo in time"))
        };
        let watch = hub.attach(runtime.clone(), &member, &[], None, &watching);
        let (watcher, (_session, echo)) = tokio::join!(watch, writes);
        assert!(watcher.expect("a watcher").is_watch());
        let Some(ChannelMsg::Message { bytes }) = echo else {
            panic!("the child died");
        };
        assert_eq!(&bytes[..], b"{}");
    })
    .expect("a runtime");
}

/// A channel whose opener left while it waited for its credential has nobody to dial it: who waits on it is told so.
#[test]
fn a_channel_whose_opener_left_uncredentialed_is_dead() {
    let hub = Arc::new(ChannelHub::default());
    let key: ChanKey = ("up".into(), "k".into(), None);
    let (writer, _sent) = std::sync::mpsc::sync_channel(8);
    let mut opened = entry(writer);
    let _ = (opened.ready_tx.send(None), opened.first_tx.send(None));
    (opened.watch_count, opened.waiters) = (1, 1);
    let waiter = opened.first_rx.clone();
    crate::lock_of(&hub.entries).insert(key.clone(), opened);
    drop(Opening(Some(&hub), &key, 1));
    assert!(crate::lock_of(&hub.entries).is_empty());
    assert!(matches!(&*waiter.borrow(), Some(Err(why)) if why == GREETER_LEFT));
}

/// The length and the front of a serial channel's line after `asks`.
fn line_after(asks: impl Iterator<Item = u64>) -> Option<(usize, Option<u64>)> {
    let hub = Arc::new(ChannelHub::default());
    let key: ChanKey = ("up".into(), "k".into(), None);
    let (writer, _sent) = std::sync::mpsc::sync_channel(8);
    crate::lock_of(&hub.entries).insert(key.clone(), entry(writer));
    for slot in asks {
        hub.push_ask(&key, 1, slot);
    }
    hub.with_entry(&key, 1, |e| (e.ask_line.len(), e.ask_line.front().copied()))
}

#[test]
fn a_serial_channel_keeps_the_places_of_64_asks_at_most() {
    assert_eq!(line_after(1..=65), Some((64, Some(2))));
}

/// What the child raises for a session that left reaches no session that goes on asking behind it.
#[test]
fn a_full_line_keeps_the_place_ahead_of_the_session_that_asked_last() {
    let asks = [1].into_iter().chain([2; 64]);
    assert_eq!(line_after(asks), Some((64, Some(1))));
}

/// A child's answers are read line by line into custody: what follows a line stays for the next read, and a line past the
/// limit comes back before it ends.
#[test]
fn a_childs_lines_are_read_one_by_one() {
    let (mut from, mut held) = (&b"{\"a\":1}\r\n{}\nrest"[..], SecureVec::new());
    for len in [9, 3, 4, 0] {
        let read = read_line(&mut from, &mut held).expect("read");
        assert_eq!(read, len);
        held.consume(read);
    }
    let long = vec![b'x'; MAX_FRAME_BYTES + 1];
    let read = read_line(&mut &long[..], &mut held).expect("read");
    assert!(read > MAX_FRAME_BYTES && !held.contains(&b'\n'));
}

#[test]
fn an_event_of_several_lines_keeps_its_name_and_its_lines() {
    let (mut framer, mut whole) = (SseFramer::default(), Vec::new());
    let event = b"event: tool\ndata: a\ndata: b\n\ndata:\n\n";
    framer.push(event, &mut whole).expect("fits");
    let want = [b"event: tool\ndata: a\ndata: b".to_vec(), Vec::new()];
    assert_eq!(whole, want);
}
