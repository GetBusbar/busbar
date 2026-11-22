// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MONEY, UD-90 (D117): a 1.5.5 LLM deployment is charged after the upgrade exactly as 1.5.5
//! charged it, end to end. The 1.5.5 source of `root/tests/migrate_moves.rs` (its root `models:`,
//! `rate_card:` in `*_utok` and `per_request_fee:`) is planned by boot's own step 1
//! (`root::migrate::step1`, `busbar_migrate::plan` over the linked images' facts), the planned
//! document boots on the shared native-listener fixture (`with_native_fixture_from_config`: a
//! real socket, the application Store and its money book), and one chat call through a loopback
//! upstream is charged its tokens at the 1.5.5 rates plus the 1.5.5 flat fee, to the cent.
//!
//! The placement of the moved card is proven in `root/tests/migrate_moves.rs`; this proves the
//! moved card is the one the boot bills by.

use super::*;

use crate::native_listener_fixture::{
    charged, retired, with_native_fixture_from_config, ScriptedUpstream,
};

/// The 1.5.5 source's priced model, as it writes it.
const MODEL: &str = "gpt";
/// The 1.5.5 source's pool, as it writes it: a request names it.
const POOL: &str = "main";
/// The 1.5.5 source's `input_utok` (micro-units, millionths of a dollar, per token).
const INPUT_UTOK: u64 = 2000;
/// The 1.5.5 source's `output_utok`.
const OUTPUT_UTOK: u64 = 8000;
/// The 1.5.5 source's `per_request_fee` (cents: 1.5.5 `config/migrate.rs` carried
/// `governance.price_per_request_cents` into it).
const PER_REQUEST_FEE: i64 = 2;
/// A `*_utok` rate is micro-units per token, 10 000 to the cent: 1.5.5's unit ("10 utok/token:
/// 100_000 input tokens = 100 cents", v1.5.5 `governance/tests/limits_tests.rs`
/// `budget_cap_derives_from_ledger_and_rate_card`), which 1.6.0 keeps (busbar-kernel
/// `cost_tests.rs` `omitted_cache_write_rate_prices_at_input`: 2.5 utok x 50M tokens = 12 500 cents).
const UTOK_PER_CENT: u64 = 10_000;
/// The counts the upstream reports, chosen so the token charge is whole cents (100 + 200).
const PROMPT_TOKENS: u64 = 500;
/// See [`PROMPT_TOKENS`].
const COMPLETION_TOKENS: u64 = 250;

/// The upstream's one chat answer, reporting [`PROMPT_TOKENS`] and [`COMPLETION_TOKENS`].
fn answer() -> String {
    busbar_contract::json::json!({
        "id": "chatcmpl-migrated",
        "object": "chat.completion",
        "created": 1,
        "model": MODEL,
        "choices": [{
            "index": 0,
            "message": { "role": "assistant", "content": "ok" },
            "finish_reason": "stop",
        }],
        "usage": {
            "prompt_tokens": PROMPT_TOKENS,
            "completion_tokens": COMPLETION_TOKENS,
            "total_tokens": PROMPT_TOKENS + COMPLETION_TOKENS,
        },
    })
    .to_string()
}

/// UD-90 end to end: the upgraded 1.5.5 document boots, serves one chat call through its
/// provider, and the key is charged one request, the reported tokens, and exactly
/// `tokens x rate + per_request_fee` as 1.5.5 billed it.
// A multi-thread runtime, as `main` boots on: the serving fixture's `{file:}` signing key is
// resolved by a synchronous reader that hands the resolve to the boot's runtime and waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_migrated_1_5_5_llm_config_is_charged_exactly_as_1_5_5_charged() {
    let _ = tracing_subscriber::fmt().with_test_writer().try_init();
    let upstream = ScriptedUpstream::start(answer());
    let posts = Arc::clone(&upstream.posts);
    // The 1.5.5 deployment: the source's config.yaml, its provider's key in the environment it
    // names, and the catalog 1.5.5 read beside it, its `openai` entry on the loopback upstream.
    std::env::set_var("OPENAI_KEY", "sk-migrated-1-5-5");
    let catalog = format!(
        "openai:\n  protocol: openai\n  base_url: \"http://127.0.0.1:{}\"\n  error_map: {{}}\n",
        upstream.port
    );
    let dir = root::test_plugins::scratch("migrate-money");
    let config = dir.join("config.yaml");
    std::fs::write(&config, crate::root::migrate::migrate_moves::SOURCE).expect("config.yaml");
    std::fs::write(dir.join("providers.yaml"), &catalog).expect("providers.yaml");
    // No listener probe: the fixture binds its own socket, never the document's `listen`.
    let no_probe = |_: &str| -> Result<Vec<String>, String> { Ok(Vec::new()) };
    let plan = crate::root::migrate::step1(&config, false, false, &no_probe)
        .unwrap_or_else(|refusal| panic!("the 1.5.5 config upgrades: {refusal}"))
        .expect("an unstamped 1.5.5 config is planned");
    let planned = plan.planned().to_owned();
    let catalog = plan
        .catalog()
        .map_or(catalog, |(_, planned)| planned.to_owned());
    std::fs::remove_dir_all(&dir).expect("remove the 1.5.5 deployment");
    let shown = planned.clone();

    with_native_fixture_from_config(&planned, &catalog, |fixture| async move {
        assert_eq!(
            fixture.per_request_fee, PER_REQUEST_FEE,
            "the 1.5.5 fee is the plane's fee:\n{shown}"
        );
        let (key, bearer) = fixture.mint_key("ud90-migrated", &[POOL]).await;
        let (shutdown_tx, shutdown_rx) = tokio::sync::broadcast::channel::<()>(1);
        let (addr, serving) = fixture.spawn(recv_shutdown(shutdown_rx));

        let chat = reqwest::Client::new()
            .post(format!("http://{addr}/v1/chat/completions"))
            .bearer_auth(&bearer)
            .json(&busbar_contract::json::json!({
                "model": POOL,
                "messages": [{"role": "user", "content": "ping"}],
            }))
            .send()
            .await
            .expect("the native listener answers the chat call");
        let status = chat.status().as_u16();
        let body = chat.text().await.expect("the chat answer reads");
        assert_eq!(
            status, 200,
            "the upgraded deployment serves the chat call: {body}"
        );
        retired(&fixture.node).await;
        assert_eq!(
            posts.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the chat call reached the provider once"
        );

        let (requests, tokens, spend) = charged(&fixture, &key.id).await;
        assert_eq!(requests, 1, "the served call is counted once");
        assert_eq!(
            tokens,
            busbar_contract::Count::from(PROMPT_TOKENS + COMPLETION_TOKENS),
            "the reported tokens are billed"
        );
        let tokens_cents =
            (PROMPT_TOKENS * INPUT_UTOK + COMPLETION_TOKENS * OUTPUT_UTOK) / UTOK_PER_CENT;
        assert_eq!(
            spend,
            i64::try_from(tokens_cents).expect("fits") + PER_REQUEST_FEE,
            "charged tokens x 1.5.5 rate + the 1.5.5 per-request fee, exactly:\n{shown}"
        );

        shutdown_tx.send(()).expect("signal the listener to stop");
        tokio::time::timeout(Duration::from_secs(2), serving)
            .await
            .expect("the listener stops once shutdown fires")
            .expect("the listener task joins");
    })
    .await;
}
