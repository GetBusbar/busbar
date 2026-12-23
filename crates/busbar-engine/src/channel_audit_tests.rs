// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Sessions under several signal keys, and turns on a channel that carries one ask at a time.

use super::*;

#[tokio::test]
async fn a_session_hears_every_key_it_listens_on_and_not_itself() {
    let hub = Arc::new(SignalHub::default());
    let keys = vec![b"one".to_vec(), b"two".to_vec()];
    let mut both = hub.register_all(keys, Some("alice"));
    for key in [&b"one"[..], b"two"] {
        hub.signal_from(0, key, (None, 0));
        assert_eq!(both.recv().await, Some((p::P_SIGNAL, key.to_vec())));
    }
    hub.signal_from(0, b"one", (Some("alice"), both.id()));
    assert!(both.rx.try_recv().is_err(), "its own signal skips it");

    both.add(vec![b"three".to_vec(), b"one".to_vec()]);
    hub.signal_from(0, b"three", (None, 0));
    hub.signal_from(0, b"one", (None, 0));
    assert_eq!(
        both.recv().await.map(|(_, key)| key),
        Some(b"three".to_vec())
    );
    assert_eq!(both.recv().await.map(|(_, key)| key), Some(b"one".to_vec()));
    assert!(both.rx.try_recv().is_err(), "one registration a key");
    drop(both);
    assert!(crate::lock_of(&hub.subs).is_empty());
}

fn entry(writer: std::sync::mpsc::SyncSender<Vec<u8>>) -> ChannelEntry {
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
