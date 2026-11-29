// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The streaming plane's other two caller dialects, end to end through the real binary, on the
//! pattern of `e2e_realtime_session.rs`. Our own tests, not conformance: no third-party suite
//! exists for either dialect.
//!
//! 1. Gemini Live (`GET /v1/realtime/gemini/{call_id}`): one session over a WebSocket against a
//!    loopback far end that replays the pinned transcript
//!    (`tests/fixtures/realtime/gemini_live_turn.jsonl`: `setup`, `setupComplete`, `realtimeInput`,
//!    `serverContent` down to `turnComplete`, `usageMetadata`). The caller is answered 101, the
//!    frames cross each way in the order the Live API reference states, and the session's unit
//!    settles once with the usage the far end reported.
//! 2. Twilio Media Streams (`GET /twilio/{call_id}`): one leg replayed from the recording
//!    (`tests/fixtures/realtime/twilio_media_stream.jsonl`: `connected`, `start`, `media`, `dtmf`,
//!    `mark`, `stop`) with the `X-Twilio-Signature` Twilio's request validation states (base64 of
//!    the HMAC-SHA1, under the account auth token, of the full URL; a WebSocket upgrade has no
//!    form parameters). The same request with a wrong signature, and one with none, is refused 401
//!    before any 101 and before the far end is dialled.
//!
//! The binary links the streaming plane, so these run in every unix build of the distribution. The
//! Twilio door's verifier is the separately installed `webhook-signature` plugin
//! (`variant: twilio`), bound to the door's route by the operator, as on every signed route.

#![cfg(unix)]

mod common;
mod e2e_support;

use std::time::Duration;

use base64::Engine as _;
use busbar_contract::json::{self, json, JsonContainerTrait as _, JsonValueTrait as _, Value};
use e2e_support::{
    bearer, gemini_live, gemini_section, realtime, realtime_section, ws_open, Deployment, Node,
    WsSession, REALTIME_PROTOCOL, WAIT, WEBHOOK_SIGNATURE_IMAGE, WS_TRANSPORT_IMAGE,
};
use futures::{SinkExt, StreamExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::Message;

/// The recorded Gemini Live turn and Twilio leg, one event per line, each with the side that
/// sends it (a `meta` row notes the connect and the close).
const GEMINI_TURN: &str = include_str!("fixtures/realtime/gemini_live_turn.jsonl");
const TWILIO_LEG: &str = include_str!("fixtures/realtime/twilio_media_stream.jsonl");

/// The Gemini door a caller opens (`{call_id}` is the caller's own).
const GEMINI_DOOR: &str = "/v1/realtime/gemini/call_e2e";

/// The Twilio door, and the one call the recording is of.
const TWILIO_PATH: &str = "/twilio/call_0001";

/// The origin the operator states Twilio requests under (`wss://` as Twilio dials it); the signed
/// URL is this plus the received path.
const TWILIO_ORIGIN: &str = "wss://edge.example.com";

/// The Twilio account auth token: the signing secret both Twilio and the deployment hold.
const TWILIO_TOKEN: &str = "e2e-twilio-account-auth-token";
const TWILIO_TOKEN_ENV: &str = "E2E_TWILIO_AUTH_TOKEN";

/// The streaming plane's route id of the telephony door (`Door::Twilio`, ids count from 1), the
/// key the operator binds its verifier by.
const TWILIO_ROUTE: u32 = 5;

/// The path the Gemini Live far end is dialled on (the API's one bidirectional socket).
const GEMINI_SOCKET: &str =
    "/ws/google.ai.generativelanguage.v1beta.GenerativeService.BidiGenerateContent";

/// Which side sends an event of a recording.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Side {
    /// The caller (a client event; for Twilio, an event of Twilio itself).
    Client,
    /// The far end (a server event).
    Server,
}

/// One event of a recording.
#[derive(Debug, Clone)]
struct Step {
    side: Side,
    event: Value,
}

fn steps(recording: &str) -> Vec<Step> {
    recording
        .lines()
        .filter(|line| !line.trim().is_empty())
        .filter_map(|line| {
            let row: Value = json::parse_str(line).expect("a recorded row is JSON");
            let side = match row["dir"].as_str() {
                Some("client") => Side::Client,
                Some("server") => Side::Server,
                Some("meta") => return None,
                other => panic!("a recorded row's side is client, server or meta: {other:?}"),
            };
            Some(Step {
                side,
                event: row["event"].clone(),
            })
        })
        .collect()
}

/// The recorded Gemini Live turn as a caller of this deployment sends it: its `setup` selects
/// the stream model the session is admitted to (`models/test-gemini`, the door's one member in
/// [`gemini_section`]) where the capture names the vendor's model. The plane refuses a `setup`
/// that selects a model the session was not admitted to before anything reaches the far end
/// (docs/voice.md, plane-streams 1ce58fa).
fn gemini_turn() -> Vec<Step> {
    steps(&GEMINI_TURN.replace("\"models/gemini-2.0-flash-exp\"", "\"models/test-gemini\""))
}

/// The message a Gemini Live frame is: the name of its one top-level member.
fn gemini_kind(event: &Value) -> Option<String> {
    event
        .as_object()?
        .iter()
        .next()
        .map(|(name, _)| name.to_owned())
}

/// The text of a frame, whether it came as a text or a binary message (Gemini Live's server
/// sends its JSON in binary frames).
fn frame_text(message: &Message) -> Option<String> {
    match message {
        Message::Text(text) => Some(text.as_str().to_owned()),
        Message::Binary(bytes) => Some(String::from_utf8_lossy(bytes).into_owned()),
        _ => None,
    }
}

fn frame_json(message: &Message) -> Option<Value> {
    json::parse_str::<Value>(&frame_text(message)?).ok()
}

/// What a far end saw of the sessions it served.
#[derive(Debug)]
enum Seen {
    /// The engine's upgrade request: its target and the credential it presented.
    Dialled {
        target: String,
        credential: Option<String>,
    },
    /// A frame arrived, named by its kind (Gemini: its member; Twilio's far end: its `type`).
    Frame(String, Value),
    /// The far end did not see what the recording says comes next.
    Wrong(String),
    /// The session ended.
    Gone,
}

/// The upgrade callback every far end here shares: it tells the test how it was dialled.
#[allow(clippy::result_large_err)] // the handshake callback's Err type is fixed by tungstenite
fn dial_callback(
    seen: mpsc::UnboundedSender<Seen>,
) -> impl FnOnce(&Request, Response) -> Result<Response, ErrorResponse> {
    move |request: &Request, response: Response| {
        let header = |name: &str| {
            request
                .headers()
                .get(name)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned)
        };
        let _ = seen.send(Seen::Dialled {
            target: request.uri().to_string(),
            // Gemini Live takes its key in `x-goog-api-key`, OpenAI Realtime a bearer.
            credential: header("authorization").or_else(|| header("x-goog-api-key")),
        });
        Ok::<Response, ErrorResponse>(response)
    }
}

/// A loopback far end; `serve` is its per-connection script.
struct FarEnd {
    port: u16,
    seen: mpsc::UnboundedReceiver<Seen>,
}

impl FarEnd {
    async fn start<F, Fut>(serve: F) -> FarEnd
    where
        F: Fn(TcpStream, mpsc::UnboundedSender<Seen>) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind the far end");
        let port = listener.local_addr().expect("its address").port();
        let (tx, seen) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                tokio::spawn(serve(stream, tx.clone()));
            }
        });
        FarEnd { port, seen }
    }

    async fn next(&mut self, what: &str) -> Seen {
        match tokio::time::timeout(WAIT, self.seen.recv()).await {
            Ok(Some(seen)) => seen,
            Ok(None) | Err(_) => panic!("the far end never saw {what}"),
        }
    }

    /// Whether the far end sees anything more within `within`.
    async fn quiet_for(&mut self, within: Duration) -> bool {
        tokio::time::timeout(within, self.seen.recv())
            .await
            .map_or(true, |more| more.is_none())
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("a runtime")
}

/// The plaintext acceptance the loopback far ends need: only the streaming plane's own audited
/// acceptance admits a `ws://` dial (no loopback exemption).
const PLAINTEXT: &str =
    "  insecure_transport: { accept: plaintext, reason: \"loopback test provider\" }\n";

// ---------------------------------------------------------------------------------------------
// Gemini Live
// ---------------------------------------------------------------------------------------------

/// A Gemini Live far end that serves one session by the recorded turn: it sends each server
/// frame in its place (as a binary message, as the Live API's server does) and waits for each
/// client frame. Frames the engine adds of its own are passed over: the plane sends its locked
/// `setup` as the far end accepts, and the caller's own `setup` follows, spliced to the lock; a
/// client frame of the turn arriving out of its place is wrong.
async fn serve_gemini(stream: TcpStream, steps: Vec<Step>, seen: mpsc::UnboundedSender<Seen>) {
    let Ok(socket) = tokio_tungstenite::accept_hdr_async(stream, dial_callback(seen.clone())).await
    else {
        return;
    };
    let (mut sink, mut source) = socket.split();
    let client_kinds: Vec<String> = steps
        .iter()
        .filter(|step| step.side == Side::Client)
        .filter_map(|step| gemini_kind(&step.event))
        .collect();
    for step in &steps {
        let kind = gemini_kind(&step.event).expect("every recorded frame names its member");
        match step.side {
            Side::Server => {
                let frame = Message::binary(step.event.to_string().into_bytes());
                if sink.send(frame).await.is_err() {
                    let _ = seen.send(Seen::Wrong(format!(
                        "the session ended before the far end sent {kind}"
                    )));
                    return;
                }
            }
            Side::Client => loop {
                match tokio::time::timeout(WAIT, source.next()).await {
                    Ok(Some(Ok(message))) => {
                        let Some(frame) = frame_json(&message) else {
                            // A ping, a close or a frame that is not JSON is not the caller's.
                            continue;
                        };
                        match gemini_kind(&frame) {
                            Some(got) if got == kind => {
                                let _ = seen.send(Seen::Frame(got, frame));
                                break;
                            }
                            // The caller's `setup` follows the plane's locked one: a second
                            // `setup` is the engine's own, not out of place.
                            Some(got) if got == "setup" => {}
                            Some(got) if client_kinds.contains(&got) => {
                                let _ = seen.send(Seen::Wrong(format!(
                                    "{got} arrived where the turn has {kind}"
                                )));
                                return;
                            }
                            _ => {}
                        }
                    }
                    Ok(Some(Err(_)) | None) => {
                        let _ = seen.send(Seen::Wrong(format!(
                            "the session ended before the caller's {kind}"
                        )));
                        return;
                    }
                    Err(_) => {
                        let _ =
                            seen.send(Seen::Wrong(format!("the caller's {kind} never arrived")));
                        return;
                    }
                }
            },
        }
    }
    // The turn is played: the far end holds the session until its far side ends it.
    while let Some(Ok(message)) = source.next().await {
        if message.is_close() {
            break;
        }
    }
    let _ = seen.send(Seen::Gone);
}

fn boot_gemini(far_end: u16) -> Node {
    gemini_live(
        Deployment::new("live-gemini"),
        &format!("ws://127.0.0.1:{far_end}"),
    )
    .staged_image("transport", WS_TRANSPORT_IMAGE)
    .section(&gemini_section(PLAINTEXT))
    .boot()
}

/// The caller's next frame whose Gemini kind is `kind`; the engine's own frames before it are
/// passed over.
async fn gemini_received(session: &mut WsSession, kind: &str) -> Message {
    let deadline = tokio::time::Instant::now() + WAIT;
    let mut passed = Vec::new();
    loop {
        match tokio::time::timeout_at(deadline, session.next()).await {
            Ok(Some(Ok(message))) => {
                let got = frame_json(&message).and_then(|frame| gemini_kind(&frame));
                if got.as_deref() == Some(kind) {
                    return message;
                }
                passed.push(got);
            }
            Ok(Some(Err(error))) => panic!("the caller's session failed before {kind}: {error}"),
            Ok(None) => panic!("the caller's session ended before {kind}; it saw {passed:?}"),
            Err(_) => panic!("the caller never received {kind}; it saw {passed:?}"),
        }
    }
}

#[test]
fn e2e_live_dialects_gemini_live_session_carries_one_turn_through_the_binary() {
    let steps = gemini_turn();
    let runtime = runtime();
    let mut far_end = runtime.block_on({
        let steps = steps.clone();
        FarEnd::start(move |stream, seen| serve_gemini(stream, steps.clone(), seen))
    });
    let node = boot_gemini(far_end.port);
    // Key access is deny by default: the key is granted the session's model under the streaming
    // plane's one grant, `allowed_streams`.
    let key = node.mint(&json!({ "name": "e2e-gemini", "allowed_streams": ["test-gemini"] }));

    runtime.block_on(async {
        let headers = [("authorization".to_owned(), bearer(&key.token))];
        let mut caller = match ws_open(node.data, GEMINI_DOOR, &headers).await {
            Ok(session) => session,
            Err(status) => panic!(
                "the Gemini Live upgrade was answered {status} instead of 101, so no session \
                 reached the far end"
            ),
        };

        // The engine dialled the far end's Live socket, presenting the deployment's key: the
        // caller's own credential never crosses to the far end.
        let Seen::Dialled { target, credential } = far_end.next("the engine's upgrade").await
        else {
            panic!("the far end's first sight of the session is its upgrade request")
        };
        assert!(
            target.starts_with(GEMINI_SOCKET),
            "the far end's door: {target}"
        );
        let credential = credential.expect("the far end is presented the deployment's key");
        assert!(
            credential.ends_with('k') && !credential.contains(&key.token),
            "the far end is given the deployment's key, never the caller's: {credential}"
        );

        // The recorded turn, in its order.
        for step in &steps {
            let kind = gemini_kind(&step.event).expect("a recorded frame names its member");
            match step.side {
                Side::Client => {
                    caller
                        .send(Message::text(step.event.to_string()))
                        .await
                        .unwrap_or_else(|error| {
                            panic!("the caller could not send {kind}: {error}")
                        });
                    match far_end.next(&kind).await {
                        Seen::Frame(got, _) => assert_eq!(got, kind),
                        other => panic!("the far end, waiting for {kind}: {other:?}"),
                    }
                }
                Side::Server => {
                    let message = gemini_received(&mut caller, &kind).await;
                    let frame = frame_json(&message).expect("the caller's frame is JSON");
                    assert_eq!(
                        frame, step.event,
                        "the far end's {kind} reached the caller unchanged"
                    );
                }
            }
        }

        // The caller ends the session as the protocol ends it: a close frame.
        caller
            .close(None)
            .await
            .expect("the caller closes its session");
        loop {
            match far_end.next("the end of the session").await {
                Seen::Gone => break,
                Seen::Wrong(why) => panic!("the far end after the turn: {why}"),
                Seen::Dialled { target, .. } => {
                    panic!("the engine dialled the far end a second time: {target}")
                }
                Seen::Frame(..) => {}
            }
        }
        assert!(
            far_end.quiet_for(Duration::from_millis(300)).await,
            "the far end saw more after the session ended"
        );
    });

    // The session is one unit, and it settles once, with the usage the far end reported
    // (`usageMetadata`: 140 prompt tokens, 80 response tokens).
    let record = node.settled_where(&key, |record| record["status"] == 101);
    let sessions = node
        .records_of(&key)
        .into_iter()
        .filter(|record| record["status"] == 101)
        .count();
    assert_eq!(
        sessions, 1,
        "the session settled as {sessions} units: {record}"
    );
    assert_eq!(
        record["usage"]["classes"]["text_tokens_in"], "140",
        "the prompt tokens the far end reported are billed: {record}"
    );
    assert_eq!(
        record["usage"]["classes"]["text_tokens_out"], "80",
        "the response tokens the far end reported are billed: {record}"
    );
}

// ---------------------------------------------------------------------------------------------
// Twilio Media Streams
// ---------------------------------------------------------------------------------------------

/// The OpenAI Realtime far end behind the telephony door: as it accepts, it sends
/// `session.created`; every frame the engine sends it is reported; once it has `appends` audio
/// appends it sends one `response.output_audio.delta` carrying `reply` (base64 mu-law), which the
/// door hands the carrier as a `media` event.
async fn serve_telephony(
    stream: TcpStream,
    appends: usize,
    reply: String,
    seen: mpsc::UnboundedSender<Seen>,
) {
    let Ok(socket) = tokio_tungstenite::accept_hdr_async(stream, dial_callback(seen.clone())).await
    else {
        return;
    };
    let (mut sink, mut source) = socket.split();
    let created = json!({
        "type": "session.created",
        "session": { "type": "realtime", "id": "sess_twilio", "model": "test-model" }
    });
    if sink.send(Message::text(created.to_string())).await.is_err() {
        return;
    }
    let mut appended = 0;
    while let Some(Ok(message)) = source.next().await {
        if message.is_close() {
            break;
        }
        let Some(frame) = frame_json(&message) else {
            continue;
        };
        let kind = frame["type"].as_str().unwrap_or_default().to_owned();
        if kind == "input_audio_buffer.append" {
            appended += 1;
        }
        let _ = seen.send(Seen::Frame(kind, frame));
        if appended == appends {
            // Once: the count moves past `appends` with the next append.
            appended += 1;
            let delta = json!({
                "type": "response.output_audio.delta",
                "response_id": "resp_twilio",
                "item_id": "item_twilio",
                "output_index": 0,
                "content_index": 0,
                "delta": reply.as_str()
            });
            if sink.send(Message::text(delta.to_string())).await.is_err() {
                break;
            }
        }
    }
    let _ = seen.send(Seen::Gone);
}

fn twilio_deployment(deployment: Deployment, binding: &str, settings: &str) -> Deployment {
    deployment
        .staged_image("transport", WS_TRANSPORT_IMAGE)
        .staged_image("auth", WEBHOOK_SIGNATURE_IMAGE)
        .identity(
            "twilio",
            &format!(
                "{{ module: webhook-signature, settings: {{ variant: twilio, \
             origin: \"{TWILIO_ORIGIN}\", signing_secret: {{ env: {TWILIO_TOKEN_ENV} }} }} }}"
            ),
        )
        .env(TWILIO_TOKEN_ENV, TWILIO_TOKEN)
        // The telephony door's principal is the verified sender: it is granted the streams the
        // operator binds it to (key access is deny by default).
        .role_binding("twilio", binding)
        .section(&realtime_section(&format!(
        "{PLAINTEXT}{settings}  routes:\n    \"{TWILIO_ROUTE}\": {{ auth_instances: [twilio] }}\n"
    )))
}

fn boot_twilio(far_end: u16) -> Node {
    let deployment = realtime(
        Deployment::new("live-twilio"),
        &format!("ws://127.0.0.1:{far_end}"),
    );
    // The telephony route bills each signed delivery, so its verifier's role names the group
    // charged for it (a billed signed route with no grouped role is not served).
    twilio_deployment(
        deployment,
        "{ group: telephony, allowed_streams: [\"*\"] }",
        "",
    )
    .section("groups:\n  telephony: {}\n")
    .boot()
}

/// Twilio's `X-Twilio-Signature` for a request to `url`: the base64 of the HMAC-SHA1, keyed by
/// the account auth token, of the full URL followed by each POST parameter sorted by name
/// (a WebSocket upgrade is a GET and has none).
fn twilio_signature(token: &str, url: &str) -> String {
    let mac = busbar_contract::crypto::legacy::hmac_sha1(token.as_bytes(), url.as_bytes())
        .expect("an HMAC-SHA1 over the URL");
    base64::engine::general_purpose::STANDARD.encode(mac)
}

/// The signature Twilio would send for `path` at the configured origin.
fn signed(path: &str) -> String {
    twilio_signature(TWILIO_TOKEN, &format!("{TWILIO_ORIGIN}{path}"))
}

/// Open the Twilio door with `signature` (`None`: no header). `Err` is the HTTP status given
/// instead of a 101.
async fn open_twilio(node: &Node, signature: Option<&str>) -> Result<WsSession, u16> {
    let headers: Vec<(String, String)> = signature
        .map(|signature| vec![("x-twilio-signature".to_owned(), signature.to_owned())])
        .unwrap_or_default();
    ws_open(node.data, TWILIO_PATH, &headers).await
}

/// The caller's next Twilio `media` event; other events before it are passed over.
async fn twilio_media(session: &mut WsSession) -> Value {
    let deadline = tokio::time::Instant::now() + WAIT;
    let mut passed = Vec::new();
    loop {
        match tokio::time::timeout_at(deadline, session.next()).await {
            Ok(Some(Ok(message))) => {
                let frame = frame_json(&message);
                match frame {
                    Some(frame) if frame["event"] == "media" => return frame,
                    other => passed.push(other.map(|frame| frame["event"].to_string())),
                }
            }
            Ok(Some(Err(error))) => panic!("the carrier's session failed before media: {error}"),
            Ok(None) => panic!("the carrier's session ended before media; it saw {passed:?}"),
            Err(_) => panic!("the carrier never received media; it saw {passed:?}"),
        }
    }
}

fn decoded(base64_audio: &str) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .decode(base64_audio)
        .expect("a recorded payload is base64")
}

#[test]
fn e2e_live_dialects_twilio_leg_carries_the_recording_through_the_binary() {
    let steps = steps(TWILIO_LEG);
    let uplink: Vec<String> = steps
        .iter()
        .filter(|step| step.side == Side::Client && step.event["event"] == "media")
        .map(|step| step.event["media"]["payload"].as_str().unwrap().to_owned())
        .collect();
    let downlink = steps
        .iter()
        .find(|step| step.side == Side::Server && step.event["event"] == "media")
        .expect("the recording has a media event for the carrier")
        .event
        .clone();
    let reply = downlink["media"]["payload"].as_str().unwrap().to_owned();
    let runtime = runtime();
    let mut far_end = runtime.block_on({
        let (appends, reply) = (uplink.len(), reply.clone());
        FarEnd::start(move |stream, seen| serve_telephony(stream, appends, reply.clone(), seen))
    });
    let node = boot_twilio(far_end.port);

    runtime.block_on(async {
        let mut carrier = match open_twilio(&node, Some(&signed(TWILIO_PATH))).await {
            Ok(session) => session,
            Err(status) => panic!(
                "the carrier's upgrade, signed as Twilio signs it, was answered {status} instead \
                 of 101"
            ),
        };
        let Seen::Dialled { target, credential } = far_end.next("the engine's upgrade").await
        else {
            panic!("the far end's first sight of the leg is its upgrade request")
        };
        assert!(
            target.starts_with("/v1/realtime"),
            "the far end's door: {target}"
        );
        assert_eq!(
            credential.as_deref(),
            Some("Bearer k"),
            "the far end is given the deployment's key; the sender's signature never crosses"
        );

        // Twilio's events, in the recording's order. The far end's `media` answers once the
        // uplink audio has crossed; Twilio's `mark` (an ack of a mark the plane never sends) and
        // the recording's server `mark` have nothing at the far end.
        for step in &steps {
            let event = step.event["event"]
                .as_str()
                .expect("a Twilio event names itself");
            match (step.side, event) {
                (Side::Client, _) => carrier
                    .send(Message::text(step.event.to_string()))
                    .await
                    .unwrap_or_else(|error| panic!("the carrier could not send {event}: {error}")),
                (Side::Server, "media") => {
                    let media = twilio_media(&mut carrier).await;
                    assert_eq!(
                        media["streamSid"], step.event["streamSid"],
                        "the carrier is answered on its own stream: {media}"
                    );
                    assert_eq!(
                        decoded(media["media"]["payload"].as_str().expect("a payload")),
                        decoded(&reply),
                        "the model's audio reaches the carrier as the recording's media payload"
                    );
                }
                (Side::Server, _) => {}
            }
        }

        // The far end saw the locked session, then each uplink payload as an audio append, in
        // the order the carrier sent them; nothing of Twilio's own events crossed.
        let mut kinds = Vec::new();
        let mut appended = Vec::new();
        loop {
            match far_end.next("the end of the leg").await {
                Seen::Frame(kind, frame) => {
                    if kind == "input_audio_buffer.append" {
                        appended.push(decoded(frame["audio"].as_str().expect("an audio append")));
                    }
                    kinds.push(kind);
                }
                Seen::Gone => break,
                Seen::Wrong(why) => panic!("the far end: {why}"),
                Seen::Dialled { target, .. } => {
                    panic!("the engine dialled the far end a second time: {target}")
                }
            }
        }
        assert_eq!(
            kinds.first().map(String::as_str),
            Some("session.update"),
            "the far end is told the locked session first: {kinds:?}"
        );
        assert_eq!(
            appended,
            uplink
                .iter()
                .map(|audio| decoded(audio))
                .collect::<Vec<_>>(),
            "the carrier's media crossed as audio appends, in order: {kinds:?}"
        );
        assert!(
            kinds
                .iter()
                .all(|kind| kind == "session.update" || kind == "input_audio_buffer.append"),
            "only the locked session and the audio crossed to the far end: {kinds:?}"
        );
    });
}

#[test]
fn e2e_live_dialects_twilio_wrong_or_missing_signature_is_refused_401_before_any_101() {
    let runtime = runtime();
    let mut far_end = runtime.block_on(FarEnd::start(|stream, seen| {
        serve_telephony(stream, usize::MAX, String::new(), seen)
    }));
    let node = boot_twilio(far_end.port);

    runtime.block_on(async {
        // A signature over another URL (another call's), one with a wrong auth token, and none.
        let other_call = signed("/twilio/call_0002");
        let wrong_token = twilio_signature(
            "not-the-account-auth-token",
            &format!("{TWILIO_ORIGIN}{TWILIO_PATH}"),
        );
        for (what, signature) in [
            ("another call's signature", Some(other_call.as_str())),
            (
                "a signature under the wrong auth token",
                Some(wrong_token.as_str()),
            ),
            ("no signature", None),
        ] {
            let answer = open_twilio(&node, signature).await.err();
            assert_eq!(
                answer,
                Some(401),
                "the upgrade with {what} is refused 401, never a 101"
            );
        }
        assert!(
            far_end.quiet_for(Duration::from_millis(500)).await,
            "a refused upgrade reached the far end"
        );

        // The same door, the same call, signed as Twilio signs it: admitted. A refusal above is
        // the signature's, not the configuration's.
        let carrier = open_twilio(&node, Some(&signed(TWILIO_PATH))).await;
        assert!(
            carrier.is_ok(),
            "the correctly signed upgrade was answered {:?}",
            carrier.err()
        );
        assert!(
            matches!(far_end.next("the admitted leg").await, Seen::Dialled { .. }),
            "the admitted leg reaches the far end"
        );
    });
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BudgetDoor {
    Realtime,
    Gemini,
    Twilio,
}

impl BudgetDoor {
    fn model(self) -> &'static str {
        match self {
            Self::Gemini => "test-gemini",
            Self::Realtime | Self::Twilio => "test-model",
        }
    }

    fn report(self) -> Value {
        match self {
            Self::Gemini => json!({
                "serverContent": {"turnComplete": true},
                "usageMetadata": {"promptTokenCount": 9, "responseTokenCount": 3, "totalTokenCount": 12}
            }),
            Self::Realtime | Self::Twilio => {
                steps(include_str!("fixtures/realtime/openai_text_turn.jsonl"))
                    .into_iter()
                    .find(|step| step.event["type"] == "response.done")
                    .expect("the recorded turn reports usage")
                    .event
            }
        }
    }
}

/// The far end waits for the caller to start its turn, reports its cost, then holds the
/// connection open. Only core can end this session.
async fn serve_budget(stream: TcpStream, seen: mpsc::UnboundedSender<Seen>, door: BudgetDoor) {
    let Ok(mut socket) =
        tokio_tungstenite::accept_hdr_async(stream, dial_callback(seen.clone())).await
    else {
        return;
    };
    while let Some(Ok(message)) = socket.next().await {
        let Some(event) = frame_json(&message) else {
            continue;
        };
        let began = match door {
            BudgetDoor::Realtime => event["type"] == "response.create",
            BudgetDoor::Gemini => event.get("realtimeInput").is_some(),
            BudgetDoor::Twilio => event["type"] == "input_audio_buffer.append",
        };
        if began {
            let report = door.report().to_string();
            let message = if door == BudgetDoor::Gemini {
                Message::binary(report.into_bytes())
            } else {
                Message::text(report)
            };
            socket.send(message).await.expect("send the usage report");
            break;
        }
    }
    while let Some(Ok(message)) = socket.next().await {
        if message.is_close() {
            break;
        }
    }
    let _ = seen.send(Seen::Gone);
}

fn budget_session(door: BudgetDoor) {
    let rt = runtime();
    let mut far = rt.block_on(FarEnd::start(move |stream, seen| {
        serve_budget(stream, seen, door)
    }));
    let url = format!("ws://127.0.0.1:{}", far.port);
    let rates = format!(
        "  rate_card:\n    {}:\n      units: {{ text_tokens_in: 1000, text_tokens_out: 1000, audio_tokens_in: 0, audio_tokens_out: 0, audio_seconds_in: 0, image_tokens_in: 0, video_tokens_in: 0, tool_calls: 0, unitemized_tokens: 0, session_ms: 0 }}\n",
        door.model()
    );
    let settings = format!("{PLAINTEXT}{rates}");
    let deploy = Deployment::new("budget-session");
    let deploy = match door {
        BudgetDoor::Realtime => deploy
            .keyless_non_llm_provider("rt", REALTIME_PROTOCOL, &url)
            .staged_image("transport", WS_TRANSPORT_IMAGE)
            .section(&realtime_section(&settings)),
        BudgetDoor::Gemini => deploy
            .keyless_non_llm_provider("gm", "gemini_live", &url)
            .staged_image("transport", WS_TRANSPORT_IMAGE)
            .section(&gemini_section(&settings)),
        BudgetDoor::Twilio => twilio_deployment(
            deploy.keyless_non_llm_provider("rt", REALTIME_PROTOCOL, &url),
            "{ group: capped, allowed_streams: [test-model] }",
            &rates,
        ),
    };
    let node = deploy
        .section("groups:\n  capped:\n    limits:\n      - { budget: 1, per: total }\n")
        .boot();
    // The signed Twilio sender gets its budget from the verifier's role binding.
    let key = (door != BudgetDoor::Twilio).then(|| {
        node.mint(&json!({
            "name": "capped", "group": "capped", "allowed_streams": [door.model()]
        }))
    });
    let records = || {
        if let Some(key) = &key {
            return node.records_of(key);
        }
        let answer = node.operator("GET", "/api/v1/admin/records?limit=1000", None);
        assert_eq!(answer.status, 200);
        // The operator's own reads of this page are admin units, sealed as records too
        // (op_class admin_read): they are not the session's, so the session's records are the rest.
        answer.json()["items"]
            .as_array()
            .expect("sealed records")
            .iter()
            .filter(|record| {
                !record["op_class"]
                    .as_str()
                    .is_some_and(|class| class.starts_with("admin_"))
            })
            .cloned()
            .collect()
    };
    rt.block_on(async {
        let mut socket = match door {
            BudgetDoor::Twilio => open_twilio(&node, Some(&signed(TWILIO_PATH))).await,
            _ => {
                let path = if door == BudgetDoor::Gemini {
                    GEMINI_DOOR
                } else {
                    "/v1/realtime?model=test-model"
                };
                ws_open(
                    node.data,
                    path,
                    &[("authorization".into(), bearer(&key.as_ref().unwrap().token))],
                )
                .await
            }
        }
        .expect("the session upgrades within budget");
        assert!(matches!(
            far.next("the upgrade").await,
            Seen::Dialled { .. }
        ));
        assert!(records().is_empty(), "the open session has not settled");
        let inputs = match door {
            BudgetDoor::Realtime => vec![json!({"type":"response.create"})],
            BudgetDoor::Gemini => gemini_turn()
                .into_iter()
                .filter(|step| step.side == Side::Client)
                .take(2)
                .map(|step| step.event)
                .collect(),
            BudgetDoor::Twilio => steps(TWILIO_LEG)
                .into_iter()
                .take(3)
                .map(|step| step.event)
                .collect(),
        };
        for input in inputs {
            socket
                .send(Message::text(input.to_string()))
                .await
                .expect("start the turn");
        }
        let mut report_seen = false;
        let mut ending_seen = false;
        let deadline = tokio::time::Instant::now() + WAIT;
        loop {
            let message = tokio::time::timeout_at(deadline, socket.next())
                .await
                .expect("the 12,000-micro report crosses the one-cent budget")
                .expect("a close frame precedes EOF")
                .expect("a WebSocket frame");
            match message {
                Message::Close(_) => break,
                Message::Ping(_) | Message::Pong(_) => continue,
                _ => {}
            }
            let event = frame_json(&message).expect("a dialect event");
            assert!(!ending_seen, "a frame followed the ending: {event}");
            if door != BudgetDoor::Twilio && !report_seen {
                assert_eq!(
                    event,
                    door.report(),
                    "the crossing report reaches the caller"
                );
                report_seen = true;
                continue;
            }
            match door {
                BudgetDoor::Realtime => {
                    assert_eq!(event["type"], "error", "{event}");
                    assert_eq!(event["error"]["code"], "budget_exhausted", "{event}");
                    assert_eq!(event["error"]["type"], "insufficient_quota", "{event}");
                }
                BudgetDoor::Gemini => assert_eq!(event["goAway"]["timeLeft"], "0s", "{event}"),
                BudgetDoor::Twilio => panic!("unexpected Twilio control frame: {event}"),
            }
            ending_seen = true;
        }
        assert_eq!(ending_seen, door != BudgetDoor::Twilio);
        assert!(matches!(
            far.next("the released provider").await,
            Seen::Gone
        ));
    });
    let until = std::time::Instant::now() + WAIT;
    let record = loop {
        let sealed = records();
        if let [record] = sealed.as_slice() {
            break record.clone();
        }
        assert!(
            sealed.is_empty() && std::time::Instant::now() < until,
            "expected one settled session, got {sealed:?}"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    let classes = e2e_support::xdialect::classes(&record);
    for (class, expected) in [("text_tokens_in", "9"), ("text_tokens_out", "3")] {
        assert_eq!(
            classes.get(class).map(String::as_str),
            Some(expected),
            "{record}"
        );
    }
    // The session fee unit is core's `per_session` (busbar_contract::plane::PER_SESSION): a fee
    // unit is the fee charged at admission, counted in `fee_count`, never a usage class
    // (e2e_websocket_upgrade::revoked_session_ends holds the same for a live session).
    assert_eq!(
        record["usage"]["fee_count"], 1,
        "the session fee is billed once: {record}"
    );
    assert!(
        !classes.contains_key("per_session"),
        "a fee unit is never billed as a usage class too: {record}"
    );
    // The usage ledger flushes independently of the sealed record.
    let until = std::time::Instant::now() + WAIT;
    loop {
        let page = node.operator("GET", "/api/v1/admin/usage", None);
        assert_eq!(page.status, 200, "{}", page.text());
        let usage = page.json();
        let total = &usage["total"];
        let count = |name: &str| {
            total[name]
                .as_u64()
                .or_else(|| total[name].as_str()?.parse().ok())
        };
        if count("requests").is_some_and(|n| n > 0) {
            assert_eq!(count("requests"), Some(1), "{usage}");
            assert_eq!(count("spend_micros"), Some(12_000), "{usage}");
            assert_eq!(records(), [record], "only this session was sealed");
            break;
        }
        assert!(
            std::time::Instant::now() < until,
            "usage never filed: {usage}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn realtime_budget_cut_renders_quota_and_settles_the_report() {
    budget_session(BudgetDoor::Realtime);
}

#[test]
fn gemini_budget_cut_renders_go_away_and_settles_the_report() {
    budget_session(BudgetDoor::Gemini);
}

#[test]
fn twilio_budget_cut_closes_the_leg_and_settles_the_provider_report() {
    budget_session(BudgetDoor::Twilio);
}
