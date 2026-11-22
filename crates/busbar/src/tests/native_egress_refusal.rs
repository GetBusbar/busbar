// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! SECURITY, LEDGER S-R14: a refused native egress dial, end to end through the HTTP image. A
//! provider's upstream the destination guard refuses at the dial is answered to the caller as a
//! failure, reaches nothing, and is explained by ONE BUSBAR-5051 line that names the dialled host
//! (its authority: host and port, never a userinfo, path or query) however many calls meet it
//! within the limiter's minute (`busbar-core-connector` `cold::egress::due`, per host and reason).
//!
//! A provider `base_url` that carries userinfo never reaches a dial: the candidate is refused at
//! plan (`root::min3_provider_catalog`, proved by `provider_catalog_routes`). The host here is a
//! name (RFC 6761 `.invalid`), so the boot's pinned admission (`admits_pinned`, which judges only
//! address literals) passes it and the refusal is the request's own dial, judged on its
//! resolution.
//!
//! Driven on the shared native-listener fixture (`native_listener_fixture.rs`): a real socket, the
//! linked LLM plane, and the transport the build assigns, opened through the admitted registry.

use super::*;

use crate::native_listener_fixture::{with_native_fixture, Deployment};
use std::io::Write;
use std::sync::Mutex;
use std::time::Duration;

/// The model the fixture's plane serves, keyed in the stated card.
const MODEL: &str = "fixture-model";
/// The deployment's one pool, the anonymous caller's whole grant.
const POOL: &str = "fixture";
/// The provider's upstream: a name that never resolves (RFC 6761), so its dial is refused.
const REFUSED_AUTHORITY: &str = "upstream.invalid:9";
/// The coded refusal every refused outbound dial is explained by.
const DIAL_REFUSED: &str = "BUSBAR-5051";

/// Everything the process logs.
#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl Write for Log {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .extend_from_slice(bytes);
        // The child's stderr reaches the runner's output even when the child is timed out.
        std::io::stderr().write_all(bytes)?;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Log {
    fn text(&self) -> String {
        String::from_utf8_lossy(
            &self
                .0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
        .into_owned()
    }

    /// The BUSBAR-5051 lines logged so far.
    fn refusals(&self) -> Vec<String> {
        self.text()
            .lines()
            .filter(|line| line.contains(DIAL_REFUSED))
            .map(str::to_owned)
            .collect()
    }
}

/// One instance of the linked LLM plane (OpenAI dialect) serving [`MODEL`] from the refused
/// upstream, the pool [`POOL`], and the anonymous caller granted exactly that pool.
fn deployment() -> Deployment {
    Deployment {
        card: crate::native_listener_fixture::plane_card(),
        sections: format!(
            "auth:\n  chain: [anonymous]\n  role_bindings:\n    anonymous:\n      \"*\": {{ \
             allowed_pools: [{POOL}] }}\nproviders:\n  upstream:\n    api_key: none\n{term}:\n  \
             models:\n    {MODEL}:\n      provider: upstream\n  insecure_transport: {{ accept: \
             plaintext, reason: \"the refused upstream is never reached\" }}\n  {POOL}:\n    \
             members:\n      - {{ model: {MODEL} }}\n",
            term = busbar_contract::section::RESERVED_POOLS_KEY,
        ),
        catalog: format!(
            "upstream:\n  protocol: openai\n  base_url: \"http://{REFUSED_AUTHORITY}\"\n  \
             error_map: {{}}\n"
        ),
    }
}

/// A chat call for the pool: status and whole body.
async fn chat(addr: std::net::SocketAddr) -> (u16, String) {
    let resp = tokio::time::timeout(
        Duration::from_secs(20),
        reqwest::Client::new()
            .post(format!("http://{addr}/v1/chat/completions"))
            .header("content-type", "application/json")
            .body(format!(
                r#"{{"model":"{POOL}","messages":[{{"role":"user","content":"ping"}}]}}"#
            ))
            .send(),
    )
    .await
    .expect("the chat call is answered in time")
    .expect("the native listener answers the chat call");
    let status = resp.status().as_u16();
    (status, resp.text().await.expect("the chat answer reads"))
}

#[tokio::test]
async fn a_refused_native_dial_names_its_host_never_its_userinfo_and_is_rate_limited() {
    let log = Log::default();
    let writer = log.clone();
    let _ = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .try_init();
    with_native_fixture(deployment(), |fixture| async move {
        let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel::<()>(1);
        let (addr, serving) = fixture.spawn(recv_shutdown(shutdown_rx));
        let before = log.refusals().len();

        let (status, body) = chat(addr).await;
        assert!(
            (500..600).contains(&status),
            "a call whose upstream dial is refused is answered as an upstream failure: {status} {body}"
        );
        let first = log.refusals();
        assert_eq!(
            first.len() - before,
            1,
            "the refused dial is explained by one BUSBAR-5051 line: {}",
            log.text()
        );
        let line = first.last().expect("the refusal's line");
        assert!(
            line.contains(&format!("outbound dial to {REFUSED_AUTHORITY} refused")),
            "the line names the dialled host: {line}"
        );
        assert!(
            !line.contains('@') && !line.contains("http://") && !line.contains("/v1"),
            "the line names the authority alone, never a userinfo, scheme or path: {line}"
        );

        let (status, body) = chat(addr).await;
        assert!(
            (500..600).contains(&status),
            "the second call is refused the same way: {status} {body}"
        );
        assert_eq!(
            log.refusals().len() - before,
            1,
            "a second refusal of the same host and reason within a minute writes no second line: {}",
            log.text()
        );

        shutdown_tx.send(()).expect("signal the listener to stop");
        tokio::time::timeout(Duration::from_secs(2), serving)
            .await
            .expect("the listener stops once shutdown fires")
            .expect("the listener task joins");
    })
    .await;
}
