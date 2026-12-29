// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE REFERENCE EXPORT (export 3.0): the smallest sink that uses what the export contract's `deliver` carries
//! after the revision. `deliver`'s head is `stream u32, delivery u64, attempt u32, lines u32` and its one blob is
//! the batch (one TEXT record per line). The reference HOLDS THE HOST TO ITS OWN STATEMENT: it counts the TEXT
//! records of the batch and refuses (R_INVALID, both numbers in the text) when the count is not `lines`; when
//! it is, it acknowledges exactly `lines`. So the boundary test (`c_boundary_fleet.rs`), which drives it through
//! the engine's real export adapter, fails at this kind's boundary if the adapter packs the head in another
//! order, omits the count, or counts something other than records.
//!
//! It remembers the head of its last delivery (`last`), so a test can read back every number the host packed.
//!
//! Optional `url` setting (a string): the sink then POSTs each line of the batch, as the body, to that URL through
//! the host's FETCH, and states the receiver's answer as facts: a 2xx takes the line; a 408, 425, 429 or 5xx stops
//! the batch with FAILED (the status, and the receiver's `Retry-After` seconds, as facts), so core decides what to
//! do; any other status is dropped with the line counted. A receiver that holds its answer holds the delivery in
//! flight. This is the engine's neutral stand-in for a sink that delivers over the network (core's export
//! lifecycle: cancellation, loss custody, shutdown); no vendor wire format is involved. Its egress class is
//! `LOOPBACK_ALLOWED` (verified TLS, or plaintext to loopback where the instance accepts it), as the pinned sink it
//! stands in for states: the open-web class refuses every `http://` FETCH, and the tests' receiver is a plaintext
//! loopback mock.
//!
//! Its describe also states a reference position (`/url`) and two secret positions (`/auth_header/value`,
//! `/auth_header/1`), so the engine's registry is proved to publish the slots an image declares.

use std::sync::Mutex;

use busbar_plugin_sdk::export::{self, Ack};
use busbar_plugin_sdk::fail::refused::{R_CONFIG, R_INVALID};
use busbar_plugin_sdk::fail::{fact, failed, Fail};
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::need::need::{self as step, Fetch};
use busbar_plugin_sdk::need::{egress, ChainBytes, TrustHandle};
use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
use busbar_plugin_sdk::records::{tag as record, Records, Reply, Writer};
use busbar_plugin_sdk::Export;

/// The numbers of one `deliver` call, as the plugin read them from the call's head.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Head {
    pub stream: u32,
    pub delivery: u64,
    pub attempt: u32,
    pub lines: u32,
    /// The TEXT records the batch held.
    pub found: u64,
}

/// The head of the most recent delivery to any instance of this image (tests run one at a time on it).
pub static LAST: Mutex<Option<Head>> = Mutex::new(None);

/// The reference sink: accepts the logs stream.
pub struct RefSink {
    /// Where each delivered line is POSTed, when the instance states one.
    url: Option<String>,
}

/// The settings: an object of strings; `url`, when present, is the POST target.
fn read_config(config: &[u8]) -> Result<Option<String>, Fail> {
    busbar_plugin_sdk::json::parse::<std::collections::HashMap<String, String>>(config)
        .map(|mut bag| bag.remove("url"))
        .map_err(|_| Fail::refused_because(R_CONFIG, "config must be an object"))
}

impl Open for RefSink {
    async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
        let url = config.with(read_config)?;
        Ok(RefSink { url })
    }

    fn check(_h: &Host, config: &[u8], ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        if let Some(url) = read_config(config)? {
            ends.fetch(&url, egress::LOOPBACK_ALLOWED);
        }
        Ok(())
    }

    fn describe(d: &mut Describe<'_>) {
        d.schema(r#"{"type":"object"}"#);
        d.ref_path("/url");
        // INTERFACE-MOVE row 17: `/url` is the endpoint setting whose host the loopback-class FETCH dials.
        d.endpoint_path(busbar_plugin_sdk::records::endpoint_purpose::FETCH, "/url");
        d.secret_path("/auth_header/value");
        d.secret_path("/auth_header/1");
        d.methods(export::M_DELIVER);
        d.item(export::tag::D_STREAMS, &[export::STREAM_LOGS as u8]);
    }
}

/// `Retry-After` as delta-seconds.
fn retry_after(headers: &[(String, busbar_plugin_sdk::secure::SecureVec)]) -> Option<u64> {
    headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("retry-after"))
        .and_then(|(_, value)| std::str::from_utf8(value).ok())
        .and_then(|value| value.trim().parse().ok())
}

impl Export for RefSink {
    async fn deliver(
        &self,
        _h: &'static Host,
        stream: u32,
        delivery: u64,
        attempt: u32,
        lines: u32,
        batch: ChainBytes,
    ) -> Result<Reply, Fail> {
        // Every record must be TEXT and must frame; the count of them is the number the host stated.
        let found = batch.with(|bytes| {
            Records::new(bytes).try_fold(0u64, |count, rec| match rec {
                Ok(rec) if rec.tag == record::TEXT => Ok(count + 1),
                _ => Err(()),
            })
        });
        let Ok(found) = found else {
            return Err(Fail::refused_because(
                R_INVALID,
                "a delivered batch is one TEXT record per line",
            ));
        };
        if let Ok(mut last) = LAST.lock() {
            *last = Some(Head {
                stream,
                delivery,
                attempt,
                lines,
                found,
            });
        }
        if found != u64::from(lines) {
            return Err(Fail::refused_because(
                R_INVALID,
                format!("the host stated {lines} lines for a delivered batch that holds {found}"),
            ));
        }
        let mut accepted = u64::from(lines);
        if let Some(url) = &self.url {
            let bodies: Vec<Vec<u8>> = batch.with(|bytes| {
                Records::new(bytes)
                    .filter_map(Result::ok)
                    .map(|rec| rec.body.to_vec())
                    .collect()
            });
            let headers: [(&str, &[u8]); 1] = [("content-type", b"application/json")];
            accepted = 0;
            let mut stop = None;
            for body in &bodies {
                let request = Fetch {
                    method: "POST",
                    url,
                    headers: &headers,
                    body,
                    max_body: 0,
                    trust: TrustHandle::NONE,
                    cert: None,
                    egress: egress::LOOPBACK_ALLOWED,
                };
                match step::fetch_status(&request).await {
                    Err(_) => {
                        stop = Some(Fail::failed_because(
                            failed::F_UNAVAILABLE,
                            "the reference export's receiver could not be reached",
                        ));
                        break;
                    }
                    Ok(answer) => match answer.status {
                        200..=299 => accepted += 1,
                        status @ (408 | 425 | 429 | 500..=599) => {
                            let mut fail = Fail::failed_because(
                                failed::F_UPSTREAM,
                                format!("the reference export's receiver answered status {status}"),
                            )
                            .with_fact(fact::FACT_BACKEND_STATUS, u64::from(status));
                            if let Some(seconds) = retry_after(&answer.headers) {
                                fail = fail.with_fact(fact::FACT_RETRY_AFTER_S, seconds);
                            }
                            stop = Some(fail);
                            break;
                        }
                        _ => accepted += 1,
                    },
                }
            }
            if accepted == 0 {
                if let Some(fail) = stop {
                    return Err(fail);
                }
            }
        }
        let mut reply = Reply::new();
        reply
            .put_pod(export::tag::ACK, &Ack { accepted })
            .map_err(Fail::from)?;
        Ok(reply)
    }
}

busbar_plugin_sdk::plugin!(Export, RefSink, former_names: "ref-export", name: "reference-export");
