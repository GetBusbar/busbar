// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Observation only: every call and declaration remains the admitted native port's. Recovered
//! from transport-http's tests/root/native_listener_observer.rs (merge 33652d3) onto the current
//! TransportPort (emit takes its pieces as EmitParts); it also writes down the stream items the
//! real port hands core (from an ingest, or from the emit, timer or event that releases them),
//! and can refuse one ingest call to drive a transport failure.

use std::sync::{Arc, Mutex};

use busbar_plugin_abi::records::{tag, Records, U32Rec};
use busbar_ports::transport::{
    ConnIn, EmitParts, TransportEvent, TransportOut, TransportPort, TransportSession,
};
use busbar_ports::PortError;

/// One stream item the real port handed core, as core received it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Input {
    Head {
        stream: u64,
        end: bool,
        method: String,
        target: String,
    },
    Body {
        stream: u64,
        bytes: Vec<u8>,
    },
    End(u64),
    Reset(u64),
}

impl Input {
    fn of(out: &TransportOut<'_>) -> Option<Self> {
        match out {
            TransportOut::StreamHead {
                stream,
                end_stream,
                head,
            } => {
                let (mut method, mut target) = (String::new(), String::new());
                for record in *head {
                    let record = record.expect("the actual native request head has valid records");
                    if record.tag == tag::H_METHOD {
                        method = record.text().unwrap().to_owned();
                    } else if record.tag == tag::H_PATH {
                        target = record.text().unwrap().to_owned();
                    }
                }
                Some(Self::Head {
                    stream: *stream,
                    end: *end_stream,
                    method,
                    target,
                })
            }
            TransportOut::StreamBody { stream, bytes, .. } => Some(Self::Body {
                stream: *stream,
                bytes: bytes.to_vec(),
            }),
            TransportOut::StreamEnd(stream) => Some(Self::End(*stream)),
            TransportOut::StreamReset { stream, .. } => Some(Self::Reset(*stream)),
            _ => None,
        }
    }
}

/// How the one refused ingest call answers: the transport refused the bytes, or it failed.
#[derive(Clone, Copy, Debug)]
pub(super) enum IngestFailure {
    Refused,
    Failed,
}

pub(super) struct ObservedNativeHttp {
    inner: Arc<dyn TransportPort>,
    begins: Mutex<Vec<(u32, u32)>>,
    heads: Mutex<Vec<u32>>,
    inputs: Mutex<Vec<Input>>,
    /// Ingest calls that carried bytes since the last `arm`.
    ingests: Mutex<usize>,
    /// The ingest call (counted from the last `arm`, first = 1) answered with this failure,
    /// without the real port seeing its bytes.
    fail: Mutex<Option<(usize, IngestFailure)>>,
}

impl ObservedNativeHttp {
    pub(super) fn new(inner: Arc<dyn TransportPort>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            begins: Mutex::new(Vec::new()),
            heads: Mutex::new(Vec::new()),
            inputs: Mutex::new(Vec::new()),
            ingests: Mutex::new(0),
            fail: Mutex::new(None),
        })
    }

    pub(super) fn accepting_begins(&self) -> usize {
        self.begins
            .lock()
            .unwrap()
            .iter()
            .filter(|(role, flags)| {
                *role == busbar_plugin_abi::transport::ROLE_SERVER
                    && *flags == busbar_plugin_abi::transport::CONN_ACCEPT
            })
            .count()
    }

    pub(super) fn response_heads(&self, status: u32) -> usize {
        self.heads
            .lock()
            .unwrap()
            .iter()
            .filter(|seen| **seen == status)
            .count()
    }

    /// Everything the real port handed core so far, in order: from its ingests and from every
    /// other call that hands core stream items (a pipelined request is opened from the call that
    /// answers the one before it, and EOF ends or resets a stream from its event).
    pub(super) fn inputs(&self) -> Vec<Input> {
        self.inputs.lock().unwrap().clone()
    }

    /// Runs one call of the real port with `sink`, writing down the stream items it hands core.
    fn observing<R>(
        &self,
        sink: &mut dyn FnMut(TransportOut<'_>),
        call: impl FnOnce(&mut dyn FnMut(TransportOut<'_>)) -> R,
    ) -> R {
        let mut seen = Vec::new();
        let result = call(&mut |out: TransportOut<'_>| {
            seen.extend(Input::of(&out));
            sink(out);
        });
        self.inputs.lock().unwrap().extend(seen);
        result
    }

    pub(super) fn ingests(&self) -> usize {
        *self.ingests.lock().unwrap()
    }

    /// Start counting ingest calls again, and refuse the `at`th one with `failure` (`None`: none).
    pub(super) fn arm(&self, fail: Option<(usize, IngestFailure)>) {
        *self.ingests.lock().unwrap() = 0;
        *self.fail.lock().unwrap() = fail;
    }
}

impl TransportPort for ObservedNativeHttp {
    fn schemes(&self) -> &[busbar_ports::transport::DeclaredScheme] {
        self.inner.schemes()
    }
    fn upgrade_words(&self) -> &[Box<str>] {
        self.inner.upgrade_words()
    }
    fn messages(&self) -> bool {
        self.inner.messages()
    }
    fn owned_head(&self) -> &[Box<str>] {
        self.inner.owned_head()
    }
    fn idle_notice(&self) -> bool {
        self.inner.idle_notice()
    }
    fn listener_slots(&self) -> &[Box<str>] {
        self.inner.listener_slots()
    }
    fn alpn(&self, role: u32) -> &[Box<str>] {
        self.inner.alpn(role)
    }
    fn defaults(&self, role: u32) -> &[(Box<str>, Box<str>)] {
        self.inner.defaults(role)
    }
    fn protocols(&self) -> &[Box<str>] {
        self.inner.protocols()
    }
    fn facts(&self) -> u64 {
        self.inner.facts()
    }
    fn begin(
        &self,
        input: &ConnIn<'_>,
        sink: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<TransportSession, PortError> {
        self.begins.lock().unwrap().push((input.role, input.flags));
        self.inner.begin(input, sink)
    }
    fn ingest(
        &self,
        session: &mut TransportSession,
        bytes: &[u8],
        sink: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        if !bytes.is_empty() {
            let call = {
                let mut ingests = self.ingests.lock().unwrap();
                *ingests += 1;
                *ingests
            };
            let failure = self
                .fail
                .lock()
                .unwrap()
                .filter(|(at, _)| *at == call)
                .map(|(_, failure)| failure);
            match failure {
                Some(IngestFailure::Refused) => {
                    return Err(PortError::Refused {
                        code: 0,
                        text: Box::from("the observed transport refused these bytes"),
                        error: None,
                    })
                }
                Some(IngestFailure::Failed) => {
                    return Err(PortError::Failed {
                        code: 0,
                        text: Box::from("the observed transport failed on these bytes"),
                        retry_after_s: None,
                        backend_status: None,
                        error: None,
                    })
                }
                None => {}
            }
        }
        self.observing(sink, |sink| self.inner.ingest(session, bytes, sink))
    }
    fn emit(
        &self,
        session: &mut TransportSession,
        stream: u64,
        pieces: u32,
        arg: u32,
        credit: u64,
        parts: EmitParts<'_>,
        sink: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        if pieces & busbar_plugin_abi::transport::E_HEAD != 0 {
            if let Some(head) = parts.head {
                for record in Records::new(head) {
                    let record = record.expect("the actual native response head has valid records");
                    if record.tag == tag::H_STATUS {
                        self.heads
                            .lock()
                            .unwrap()
                            .push(record.pod::<U32Rec>().unwrap().value);
                    }
                }
            }
        }
        self.observing(sink, |sink| {
            self.inner
                .emit(session, stream, pieces, arg, credit, parts, sink)
        })
    }
    fn timer(
        &self,
        session: &mut TransportSession,
        sink: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        self.observing(sink, |sink| self.inner.timer(session, sink))
    }
    fn datagram(
        &self,
        session: &mut TransportSession,
        path: u32,
        secured: bool,
        bytes: &[u8],
        sink: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        self.observing(sink, |sink| {
            self.inner.datagram(session, path, secured, bytes, sink)
        })
    }
    fn event(
        &self,
        session: &mut TransportSession,
        event: TransportEvent<'_>,
        sink: &mut dyn FnMut(TransportOut<'_>),
    ) -> Result<(), PortError> {
        self.observing(sink, |sink| self.inner.event(session, event, sink))
    }
}
