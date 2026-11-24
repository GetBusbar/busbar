// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! W1-K11: core's side of the transport dial case (IF §12.13, §14). The case file's arms run end to end in
//! busbar-plugin-test (owner W1-K8A, WBS rule 10); these pin the rules core alone decides, over a fake carrier.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use busbar_plugin_abi::host_side::caller::BoxFut;
use busbar_plugin_abi::records::{tag, Records, Reply, Writer};
use futures::executor::block_on;

use super::{
    resolve, Carried, DatagramCarrier, DatagramLeg, DialOpening, LegPiece, Lines, Rendezvous,
};
use crate::plugin_records::RecordsDenied;

/// What a leg's `send` took: (stream, flags, payload).
type SentLog = Arc<Mutex<Vec<(u64, u32, Vec<u8>)>>>;

fn lines(media: &[&str], channels: &[&str]) -> Lines {
    Lines {
        media: media.iter().map(|&m| m.into()).collect(),
        channels: channels.iter().map(|&c| c.into()).collect(),
    }
}

fn pairs(list: &[(&str, &str)]) -> Vec<u8> {
    let mut out = Reply::new();
    for (name, value) in list {
        out.put_pair(tag::PAIR, name, value.as_bytes()).unwrap();
    }
    out.as_bytes().to_vec()
}

struct Leg {
    /// An accepted leg's settled lines; `None` = the leg closed.
    caller: Option<Lines>,
    /// A dialled leg's answered lines.
    answered: Lines,
    closed: Arc<AtomicBool>,
    /// What `send` took.
    sent: SentLog,
    /// The pieces `next` hands the bridge, in order; then `None` (the session closed).
    pieces: Arc<Mutex<Vec<LegPiece>>>,
    /// The kind each stream's head stated (stream, SK_*).
    kinds: Vec<(u64, u32)>,
}

impl DatagramLeg for Leg {
    fn stream_kind(&self, stream: u64) -> Option<u32> {
        self.kinds
            .iter()
            .find(|(s, _)| *s == stream)
            .map(|(_, kind)| *kind)
    }
    fn send<'a>(
        &'a self,
        stream: u64,
        flags: u32,
        payload: &'a [u8],
    ) -> BoxFut<'a, Result<(), RecordsDenied>> {
        self.sent
            .lock()
            .unwrap()
            .push((stream, flags, payload.to_vec()));
        Box::pin(async { Ok(()) })
    }
    fn next(&self) -> BoxFut<'_, Option<LegPiece>> {
        let mut pieces = self.pieces.lock().unwrap();
        let piece = (!pieces.is_empty()).then(|| pieces.remove(0));
        Box::pin(async move { piece })
    }
    fn settled(&self) -> BoxFut<'_, Result<Lines, RecordsDenied>> {
        let got = self.caller.clone().ok_or(RecordsDenied::Unavailable);
        Box::pin(async move { got })
    }
    fn answer<'a>(&'a self, description: &'a str) -> BoxFut<'a, Result<Lines, RecordsDenied>> {
        assert_eq!(description, "answer-sdp");
        let got = self.answered.clone();
        Box::pin(async move { Ok(got) })
    }
    fn close(&self) {
        self.closed.store(true, Ordering::SeqCst);
    }
}

#[derive(Default)]
struct Carrier {
    caller: Option<Lines>,
    answered: Lines,
    closed: Arc<AtomicBool>,
    dialled: Mutex<Vec<(u32, Vec<u8>)>>,
    sent: SentLog,
    pieces: Arc<Mutex<Vec<LegPiece>>>,
    kinds: Vec<(u64, u32)>,
}

impl Carrier {
    fn leg(&self) -> Box<dyn DatagramLeg> {
        Box::new(Leg {
            caller: self.caller.clone(),
            answered: self.answered.clone(),
            closed: Arc::clone(&self.closed),
            sent: Arc::clone(&self.sent),
            pieces: Arc::clone(&self.pieces),
            kinds: self.kinds.clone(),
        })
    }
}

impl DatagramCarrier for Carrier {
    fn accept<'a>(
        &'a self,
        _route: u32,
        offer: &'a str,
    ) -> BoxFut<'a, Result<Carried, RecordsDenied>> {
        assert_eq!(offer, "caller-offer");
        let leg = self.leg();
        Box::pin(async move { Ok(("caller-answer".into(), leg)) })
    }
    fn dial<'a>(
        &'a self,
        route: u32,
        opening: &'a [u8],
    ) -> BoxFut<'a, Result<Carried, RecordsDenied>> {
        self.dialled.lock().unwrap().push((route, opening.to_vec()));
        let leg = self.leg();
        Box::pin(async move { Ok(("local-offer".into(), leg)) })
    }
}

fn media(carrier: Carrier) -> Rendezvous<Carrier> {
    Rendezvous::new(carrier)
}

/// Transport dial case (a), core part: the accepted caller leg (one audio line, channel `alpha-events`) gives exactly
/// `media`=`audio`, `channel`=`alpha-events`, and the dial hands those bytes on unchanged as `ConnInfo.head`.
#[test]
fn accepted_leg_opening_is_its_lines_then_channels_and_dials_unchanged() {
    let core = media(Carrier {
        caller: Some(lines(&["audio"], &["alpha-events"])),
        ..Carrier::default()
    });
    let (answer, caller) = block_on(core.accept(3, "caller-offer")).unwrap();
    assert_eq!(&*answer, "caller-answer");
    let opening = block_on(caller.opening()).unwrap();
    let read: Vec<(String, Vec<u8>)> = Records::new(&opening)
        .map(|r| {
            let r = r.unwrap();
            assert_eq!(r.tag, tag::PAIR);
            let (name, value) = r.pair().unwrap();
            (name.to_owned(), value.to_vec())
        })
        .collect();
    assert_eq!(
        read,
        [
            ("media".to_owned(), b"audio".to_vec()),
            ("channel".to_owned(), b"alpha-events".to_vec())
        ]
    );
    let (offer, _upstream) = block_on(core.dial(9, &opening)).unwrap();
    assert_eq!(&*offer, "local-offer");
    assert_eq!(
        *core.carrier.dialled.lock().unwrap(),
        [(9, opening.to_vec())]
    );
}

/// `opening` is a caller leg's answer only: a closed leg or one with nothing settled is `Unavailable`, a
/// dialled bridge `Invalid`; and `remote` is a dialled bridge's only.
#[test]
fn each_bridge_answers_only_its_own_side() {
    let closed = media(Carrier::default());
    let (_, bridge) = block_on(closed.accept(1, "caller-offer")).unwrap();
    assert_eq!(block_on(bridge.opening()), Err(RecordsDenied::Unavailable));

    let empty = media(Carrier {
        caller: Some(Lines::default()),
        ..Carrier::default()
    });
    let (_, mut bridge) = block_on(empty.accept(1, "caller-offer")).unwrap();
    assert_eq!(block_on(bridge.opening()), Err(RecordsDenied::Unavailable));
    assert_eq!(
        block_on(bridge.remote("answer-sdp")),
        Err(RecordsDenied::Invalid)
    );

    let (_, dialled) = block_on(empty.dial(1, &pairs(&[("media", "audio")]))).unwrap();
    assert_eq!(block_on(dialled.opening()), Err(RecordsDenied::Invalid));
}

/// Transport dial case (b), core part: an answered leg that does not mirror the opening closes the dialled session,
/// `remote` is `Invalid`, and the refusal carries `mirrored`'s text (count, kind, or a missing channel).
#[test]
fn a_non_mirroring_answer_closes_the_dial_with_mirrored_text() {
    let opening = pairs(&[("media", "audio"), ("channel", "alpha-events")]);
    for (answered, text) in [
        (
            lines(&["video"], &["alpha-events"]),
            "line 0 is `audio` on the caller's leg and `video` upstream",
        ),
        (
            lines(&["audio", "audio"], &["alpha-events"]),
            "the upstream leg carries 2 line(s), the caller's 1",
        ),
        (
            lines(&["audio"], &[]),
            "the upstream leg carries no channel `alpha-events`",
        ),
    ] {
        let core = media(Carrier {
            answered,
            ..Carrier::default()
        });
        let (_, mut bridge) = block_on(core.dial(2, &opening)).unwrap();
        assert_eq!(
            block_on(bridge.remote("answer-sdp")),
            Err(RecordsDenied::Invalid)
        );
        assert!(core.carrier.closed.load(Ordering::SeqCst), "{text}");
        assert_eq!(bridge.refusal(), Some(text));
    }
}

/// Transport dial case (c), core part: a mirroring answer (extra channels the far end opened are its own) opens the
/// bridge and nothing is closed.
#[test]
fn a_mirroring_answer_opens_the_bridge() {
    let core = media(Carrier {
        answered: lines(&["audio"], &["alpha-events", "far-own"]),
        ..Carrier::default()
    });
    let opening = pairs(&[("media", "audio"), ("channel", "alpha-events")]);
    let (_, mut bridge) = block_on(core.dial(2, &opening)).unwrap();
    assert_eq!(block_on(bridge.remote("answer-sdp")), Ok(()));
    assert!(!core.carrier.closed.load(Ordering::SeqCst));
    assert_eq!(bridge.refusal(), None);
}

/// Transport dial case (d), core part: an opening that is empty, names anything but `media`/`channel`, puts a
/// `channel` before a `media`, carries an empty or multi-line value, or holds a record that is no PAIR is
/// `Invalid`, and the carrier is never reached.
#[test]
fn a_dial_with_an_opening_it_cannot_state_is_never_dialled() {
    let mut bad = vec![
        Vec::new(),
        pairs(&[("channel", "alpha-events"), ("media", "audio")]),
        pairs(&[("mirror", "1")]),
        pairs(&[("media", "")]),
        pairs(&[("media", "audio\r\nm=video")]),
        pairs(&[("media", "audio video")]),
        pairs(&[("channel", "a\nb")]),
        vec![0xff; 3],
    ];
    let mut fact = Reply::new();
    fact.put(tag::FACT_TEXT, b"media").unwrap();
    bad.push(fact.as_bytes().to_vec());
    let core = media(Carrier::default());
    for opening in &bad {
        assert!(
            matches!(block_on(core.dial(4, opening)), Err(RecordsDenied::Invalid)),
            "{opening:?}"
        );
    }
    assert!(core.carrier.dialled.lock().unwrap().is_empty());
    assert_eq!(
        Lines::read(&pairs(&[("channel", "only-a-channel")])),
        Ok(lines(&[], &["only-a-channel"]))
    );
}

/// The datagram UP_NEW PAIR* resolution K8 runs (§12.13): one decimal `mirror` alone, or valid lines;
/// anything else is the FAULT.
#[test]
fn up_new_pairs_resolve_to_one_mirror_or_valid_lines() {
    fn p(list: &[(&'static str, &'static str)]) -> Result<DialOpening, RecordsDenied> {
        resolve(list.iter().map(|&(n, v)| (n, v.as_bytes())))
    }
    assert_eq!(p(&[("mirror", "1")]), Ok(DialOpening::Mirror(1)));
    assert_eq!(
        p(&[("media", "audio"), ("channel", "alpha-events")]),
        Ok(DialOpening::Lines(lines(&["audio"], &["alpha-events"])))
    );
    let bad: [&[(&str, &str)]; 10] = [
        &[],
        &[("mirror", "")],
        &[("mirror", "+1")],
        &[("mirror", "one")],
        &[("mirror", "99999999999999999999999")],
        &[("mirror", "1"), ("mirror", "2")],
        &[("mirror", "1"), ("media", "audio")],
        &[("media", "audio"), ("mirror", "1")],
        &[("channel", "c"), ("media", "audio")],
        &[("label", "x")],
    ];
    for bad in bad {
        assert_eq!(p(bad), Err(RecordsDenied::Invalid), "{bad:?}");
    }
}

// ---- the carry between a leg and the plane (DatagramBridge::send/next, MediaHeld::carry/recv) -------------------

const AUDIO: u64 = 1 << 32;
const EVENTS: u64 = 7;

/// A caller leg with one audio line (stream `AUDIO`, SK_MEDIA) and one channel (stream `EVENTS`, SK_CHANNEL).
fn carrying() -> Carrier {
    use busbar_plugin_abi::plane::{SK_CHANNEL, SK_MEDIA};
    Carrier {
        caller: Some(lines(&["audio"], &["events"])),
        kinds: vec![(AUDIO, SK_MEDIA), (EVENTS, SK_CHANNEL)],
        ..Carrier::default()
    }
}

/// One RV_ACCEPT exchange's holder, as a session holds it under that exchange (`port_intents` `rendezvous_accept`).
fn accepted(core: &Rendezvous<Carrier>) -> crate::plane_driver::port_services::MediaHeld {
    let (_answer, bridge) = block_on(core.accept(3, "caller-offer")).unwrap();
    crate::plane_driver::port_services::MediaHeld::new(bridge)
}

/// One UP_NEW(CARRIER_DATAGRAM) exchange's holder: a dialled bridge.
fn dialled(core: &Rendezvous<Carrier>) -> crate::plane_driver::port_services::MediaHeld {
    let opening = pairs(&[("media", "audio"), ("channel", "events")]);
    let (_offer, bridge) = block_on(core.dial(3, &opening)).unwrap();
    crate::plane_driver::port_services::MediaHeld::new(bridge)
}

/// A leg piece: the stream id (8 bytes LE), then `rest`.
fn leg_piece(flags: u32, stream: u64, rest: &[u8]) -> LegPiece {
    let mut bytes = stream.to_le_bytes().to_vec();
    bytes.extend_from_slice(rest);
    LegPiece { flags, bytes }
}

/// Every piece the holder hands its session until the leg closed: (from, flags, bytes).
fn drain(held: &mut crate::plane_driver::port_services::MediaHeld) -> Vec<(u32, u32, Vec<u8>)> {
    use crate::channels::ChannelMsg;
    use crate::plane_driver::port_channels::Held;
    let mut got = Vec::new();
    loop {
        match block_on(held.recv()) {
            Some(ChannelMsg::Piece { from, flags, bytes }) => {
                got.push((from, flags, bytes.to_vec()))
            }
            Some(ChannelMsg::Ended) => return got,
            Some(ChannelMsg::Message(_)) | None => {
                panic!("a rendezvous leg yields pieces, then its end")
            }
        }
    }
}

/// An EX_MSG on the rendezvous exchange is taken by the held bridge and reaches the leg with its stream and flags.
#[test]
fn a_plane_message_on_a_headed_stream_reaches_the_legs_send() {
    use crate::plane_driver::port_channels::Held;
    use busbar_plugin_abi::plane::MSG_BINARY;
    let core = media(carrying());
    let mut held = accepted(&core);
    assert!(held.rendezvous());
    assert_eq!(
        block_on(held.carry(b"opus frame", AUDIO, MSG_BINARY)),
        Ok(())
    );
    assert_eq!(
        *core.carrier.sent.lock().unwrap(),
        [(AUDIO, MSG_BINARY, b"opus frame".to_vec())]
    );
}

/// D-MEDIA-GENERIC-PATH, MSG_FLUSH: a flush (its flags word alone, no payload) on a media stream reaches the leg's
/// `send` with MSG_FLUSH and nothing else.
#[test]
fn a_flush_on_a_media_stream_reaches_the_legs_send_with_msg_flush() {
    use crate::plane_driver::port_channels::Held;
    use busbar_plugin_abi::plane::{MSG_FLUSH, SK_MEDIA};
    let core = media(carrying());
    let mut held = accepted(&core);
    assert_eq!(held.stream_kind(AUDIO), Some(SK_MEDIA));
    assert_eq!(block_on(held.carry(&[], AUDIO, MSG_FLUSH)), Ok(()));
    assert_eq!(
        *core.carrier.sent.lock().unwrap(),
        [(AUDIO, MSG_FLUSH, Vec::new())]
    );
}

/// An empty EX_MSG without MSG_FLUSH is no message: refused before the leg, which never sees it.
#[test]
fn an_empty_message_without_flush_is_refused_and_never_reaches_the_leg() {
    use crate::plane_driver::port_channels::Held;
    use busbar_plugin_abi::plane::MSG_BINARY;
    let core = media(carrying());
    let mut held = accepted(&core);
    assert_eq!(
        block_on(held.carry(&[], AUDIO, MSG_BINARY)),
        Err(RecordsDenied::Invalid)
    );
    assert!(core.carrier.sent.lock().unwrap().is_empty());
}

/// A message on a stream no head announced never reaches the leg, nor does a flush or a paced frame on a stream
/// whose head stated a channel (core's rule, before the carrier).
#[test]
fn a_plane_message_on_a_stream_with_no_head_or_a_flush_off_a_media_stream_never_reaches_the_leg() {
    use crate::plane_driver::port_channels::Held;
    use busbar_plugin_abi::plane::{MSG_BINARY, MSG_FLUSH, MSG_PACED, MSG_TEXT};
    let core = media(carrying());
    let mut held = accepted(&core);
    assert_eq!(held.stream_kind(99), None);
    assert_eq!(
        block_on(held.carry(b"early", 99, MSG_BINARY)),
        Err(RecordsDenied::Invalid),
        "no head yet"
    );
    assert_eq!(
        block_on(held.carry(&[], EVENTS, MSG_FLUSH)),
        Err(RecordsDenied::Invalid),
        "a flush on a channel stream"
    );
    assert_eq!(
        block_on(held.carry(b"{}", EVENTS, MSG_TEXT | MSG_PACED)),
        Err(RecordsDenied::Invalid),
        "a paced frame on a channel stream"
    );
    assert!(core.carrier.sent.lock().unwrap().is_empty());
    assert_eq!(block_on(held.carry(b"{}", EVENTS, MSG_TEXT)), Ok(()));
}

/// The pieces of an accepted (RV_ACCEPT) leg reach the session FROM_CLIENT, flags and bytes as the leg made them,
/// and a closed leg ends the exchange.
#[test]
fn an_accepted_legs_pieces_come_from_the_client_in_order_then_the_end() {
    use busbar_plugin_abi::plane::{FROM_CLIENT, P_BINARY, P_END, P_FIN, P_HEAD};
    let core = media(carrying());
    core.carrier.pieces.lock().unwrap().extend([
        leg_piece(P_HEAD, AUDIO, b"head"),
        leg_piece(P_BINARY | P_FIN, AUDIO, b"frame"),
        leg_piece(P_END, AUDIO, b""),
    ]);
    let mut held = accepted(&core);
    let got = drain(&mut held);
    assert_eq!(
        got,
        [
            (FROM_CLIENT, P_HEAD, leg_piece(0, AUDIO, b"head").bytes),
            (
                FROM_CLIENT,
                P_BINARY | P_FIN,
                leg_piece(0, AUDIO, b"frame").bytes
            ),
            (FROM_CLIENT, P_END, leg_piece(0, AUDIO, b"").bytes),
        ]
    );
}

/// The pieces of a dialled (UP_NEW) leg reach the session FROM_UPSTREAM.
#[test]
fn a_dialled_legs_pieces_come_from_upstream() {
    use busbar_plugin_abi::plane::{FROM_UPSTREAM, P_BINARY, P_FIN, P_HEAD};
    let core = media(carrying());
    core.carrier.pieces.lock().unwrap().extend([
        leg_piece(P_HEAD, AUDIO, b"head"),
        leg_piece(P_BINARY | P_FIN, AUDIO, b"frame"),
    ]);
    let mut held = dialled(&core);
    let froms: Vec<(u32, u32)> = drain(&mut held)
        .into_iter()
        .map(|(from, flags, _)| (from, flags))
        .collect();
    assert_eq!(
        froms,
        [(FROM_UPSTREAM, P_HEAD), (FROM_UPSTREAM, P_BINARY | P_FIN)]
    );
}

/// D4: a message of the leg on a stream no head announced (or one that already ended, or a piece too short to
/// name its stream) is never delivered; the streams that were announced still are.
#[test]
fn a_leg_message_on_a_stream_with_no_head_is_never_delivered() {
    use busbar_plugin_abi::plane::{FROM_CLIENT, P_BINARY, P_END, P_FIN, P_HEAD, P_TEXT};
    let core = media(carrying());
    core.carrier.pieces.lock().unwrap().extend([
        leg_piece(P_BINARY | P_FIN, AUDIO, b"before its head"),
        LegPiece {
            flags: P_TEXT | P_FIN,
            bytes: b"short".to_vec(),
        },
        leg_piece(P_END, EVENTS, b""),
        leg_piece(P_HEAD, AUDIO, b"head"),
        leg_piece(P_BINARY | P_FIN, AUDIO, b"frame"),
        leg_piece(P_END, AUDIO, b""),
        leg_piece(P_BINARY | P_FIN, AUDIO, b"after its end"),
    ]);
    let mut held = accepted(&core);
    let got: Vec<(u32, u32)> = drain(&mut held)
        .into_iter()
        .map(|(from, flags, _)| (from, flags))
        .collect();
    assert_eq!(
        got,
        [
            (FROM_CLIENT, P_HEAD),
            (FROM_CLIENT, P_BINARY | P_FIN),
            (FROM_CLIENT, P_END)
        ]
    );
}
