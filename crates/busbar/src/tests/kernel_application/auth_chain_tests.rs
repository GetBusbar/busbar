// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE DATA AUTH CHAIN AS THE PRODUCT ASSEMBLES IT. The signed OIDC image (the MIN-3 cdylib
//! `BUSBAR_TEST_AUTH_OIDC_CDYLIB` names) is dropped into the fixture's plugins directory, admitted
//! by the fixture's bootstrap, and every configured `identity-providers` instance is opened as
//! serving opens it (`ServingFixture::auth`). A chain is the one a listener slot binds:
//! `AuthSet::data_chain` over the configured names, the built-in members `keys` and `anonymous`
//! beside the opened instances. A request is a charged request snapshot, verified by
//! `NativeChain::prepare_snapshot` as the data admission verifies it.

use crate::test_common as common;

use busbar_kernel::auth::native_chain::{NativeChain, NativePreparedAnswer};
use busbar_kernel::auth::AuthMiddleware;
use std::sync::Arc;
use std::time::{Duration, Instant};

const AUDIENCE: &str = "api://auth-ordinary-chain";

/// The issuer-qualified principal the pinned OIDC verifier names `sub` by.
fn principal(sub: &str) -> String {
    format!("oidc-v2:aHR0cHM6Ly9pc3N1ZXIuZTJlLmludmFsaWQ:{sub}")
}

/// The module word the engine admits the OIDC image under: the image's own name.
fn oidc_module() -> String {
    let artifact = common::plugins::token_verifier_cdylib_path()
        .expect("the freshly built actual OIDC product is required");
    crate::root::test_plugins::native_image(&artifact).name
}

/// One deployment's identity providers, opened as serving opens them, and the generation its
/// chains are assembled for.
struct Opened {
    auth: crate::root::min3_boot::fixture::auth::AuthFixture,
    epoch: u64,
    _serving: crate::root::min3_boot::fixture::ServingFixture,
    _app: Arc<busbar_kernel::state::App>,
}

impl Opened {
    /// The data chain a listener slot binds for the configured chain `names`.
    fn chain(&self, names: &[&str]) -> Result<Arc<NativeChain>, String> {
        let names: Vec<Box<str>> = names.iter().map(|name| Box::from(*name)).collect();
        self.auth.set.data_chain(self.epoch, &names).map(Arc::new)
    }
}

/// Stage the signed OIDC image in a new scratch plugins directory, configure one OIDC provider per
/// `(name, settings)` and open them through the fixture's admitted images, each holding its
/// issuer's key set.
async fn open(
    tag: &str,
    providers: Vec<(&str, serde_json::Map<String, serde_json::Value>)>,
) -> Opened {
    open_with(tag, providers, true).await
}

/// [`open`]; `warm: false` leaves each instance holding whatever its own open fetched.
async fn open_with(
    tag: &str,
    providers: Vec<(&str, serde_json::Map<String, serde_json::Value>)>,
    warm: bool,
) -> Opened {
    use busbar_kernel::auth::native_chain::BuiltIn;
    crate::dist_root_install::install();
    crate::root::connector::install_io_reactor();
    let module = oidc_module();
    let directory = common::plugins::scratch(tag);
    common::credentials::install_auth_plugin(&directory, &module, true);
    let mut identity_providers = serde_json::Map::new();
    let mut chain = Vec::new();
    for (name, settings) in providers {
        identity_providers.insert(
            name.to_owned(),
            serde_json::json!({ "module": module, "settings": settings }),
        );
        chain.push(name.to_owned());
    }
    if chain.is_empty() {
        // No provider: the deployment is the named open relay (an empty chain is refused).
        chain.push(busbar_kernel::auth::native_chain::ANONYMOUS.to_owned());
    }
    // The battery's identity provider is a loopback JWKS: the one allowance 1.6.0 has for a
    // private identity provider is the private-address refusal off (docs/configuration.md
    // `outbound.block_private_addresses`).
    let deploy = busbar_kernel::config::deploy_from_deserializer(
        serde_json::json!({
            "providers": {},
            "outbound": { "block_private_addresses": false },
            "identity-providers": identity_providers,
            "auth": { "chain": chain.clone() },
            "store": { "module": crate::root::test_plugins::linked_store_module() },
            "advanced": {},
        }),
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("the deployment parses");
    let cfg = busbar_kernel::config::resolve(&deploy, &Default::default())
        .expect("the deployment resolves");
    let plugins = crate::root::test_plugins::trusted_config(&directory);
    let rules = Arc::new(crate::root::door_steps::Rules::default())
        as Arc<dyn busbar_kernel::appbuild::RootRules>;
    let (_admitted, serving) = crate::root::min3_boot::fixture::open(&cfg, &plugins, rules)
        .await
        .expect("the actual root admits the signed OIDC product")
        .admit_serving()
        .await;
    let app = crate::root::min3_auth::tests::physical_app().await;
    let auth = serving
        .auth(&cfg, &app)
        .await
        .expect("every configured OIDC provider opens as serving opens it");
    let epoch = app
        .config_generation
        .load(std::sync::atomic::Ordering::Acquire);
    if warm {
        // Precondition: each instance holds its issuer's key set, refreshed as core refreshes it
        // (the instance's open fetches it best-effort; a failure there is only logged).
        for name in chain.iter().filter(|name| !BuiltIn::is(name.as_str())) {
            auth.set
                .get(name)
                .expect("every configured provider is an opened instance")
                .opened
                .port
                .refresh(cx())
                .await
                .unwrap_or_else(|error| {
                    panic!("identity-providers.{name} fetches its key set: {error:?}")
                });
        }
    }
    Opened {
        auth,
        epoch,
        _serving: serving,
        _app: app,
    }
}

fn cx() -> busbar_ports::CallCx {
    busbar_ports::CallCx {
        deadline: Instant::now() + Duration::from_secs(30),
        request_id: 1,
        stack: Default::default(),
        mono_ns: 0,
    }
}

/// A data request presenting `authorization` (none: no credential at all), charged as the
/// listener charges it.
fn request(
    authorization: Option<&str>,
) -> Arc<busbar_kernel::inbound::request_snapshot::ChargedRequestSnapshot> {
    use busbar_kernel::inbound::request_snapshot::{ChargedRequestSnapshot, SnapshotInput};
    use busbar_kernel::limits::process_admission::{AdmissionClass, ProcessAdmission};
    let process = ProcessAdmission::new(2);
    let lease = process.try_enter(AdmissionClass::Operator).unwrap();
    let headers: Vec<(&str, &[u8])> = authorization
        .map(|value| ("authorization", value.as_bytes()))
        .into_iter()
        .collect();
    ChargedRequestSnapshot::capture(
        SnapshotInput {
            method: "POST",
            path: "/v1/chat/completions",
            query: "",
            query_present: false,
            authority: "node",
            headers: headers.iter().copied(),
            peer: "127.0.0.1",
            tls_peer_cert: &[],
            body: b"{}",
            now_s: busbar_kernel::store::now(),
        },
        &lease,
    )
    .expect("the request snapshot is charged")
}

async fn prepare(chain: &Arc<NativeChain>, authorization: Option<&str>) -> NativePreparedAnswer {
    chain
        .prepare_snapshot(cx(), request(authorization))
        .await
        .expect("the actual chain answers")
}

fn shown(answer: &NativePreparedAnswer) -> &'static str {
    match answer {
        NativePreparedAnswer::Identity(_) => "an identity",
        NativePreparedAnswer::NotMine => "not mine",
        NativePreparedAnswer::Rejected => "rejected",
        NativePreparedAnswer::Held => "held",
    }
}

/// Whether the chain refused to identify the caller: no member verified it.
fn denied(answer: &NativePreparedAnswer) -> bool {
    matches!(
        answer,
        NativePreparedAnswer::NotMine | NativePreparedAnswer::Rejected
    )
}

fn bearer(token: &str) -> String {
    format!("Bearer {token}")
}

#[tokio::test]
async fn test_chain_identifies_with_module_and_principal() {
    let module = oidc_module();
    let opened = open(
        "auth-ordinary-chain-test_chain_identifies_with_module_and_principal",
        vec![(module.as_str(), common::credentials::settings(AUDIENCE))],
    )
    .await;
    let chain = opened
        .chain(&[module.as_str()])
        .expect("the real auth chain assembles");
    let token = common::credentials::token_for("dev", &["dev"], AUDIENCE);
    match prepare(&chain, Some(&bearer(&token))).await {
        NativePreparedAnswer::Identity(identified) => {
            assert_eq!(identified.provider(), module);
            assert_eq!(identified.identity().subject(), principal("dev"));
            assert_eq!(
                identified.identity().groups().collect::<Vec<_>>(),
                vec!["dev"]
            );
        }
        other => panic!("expected an identity, got {}", shown(&other)),
    }
    let again = prepare(&chain, Some(&bearer(&token))).await;
    assert!(
        matches!(again, NativePreparedAnswer::Identity(_)),
        "the verified token verifies again, got {}",
        shown(&again)
    );
    assert!(!chain.is_open());
}

#[tokio::test]
async fn test_nonempty_chain_fails_closed_on_all_pass() {
    let module = oidc_module();
    // No credential presented here is a token of this issuer: the refusals hold whatever key set
    // the instance holds, so the case does not take the key-set precondition.
    let opened = open_with(
        "auth-ordinary-chain-test_nonempty_chain_fails_closed_on_all_pass",
        vec![(module.as_str(), common::credentials::settings(AUDIENCE))],
        false,
    )
    .await;
    let chain = opened
        .chain(&[module.as_str()])
        .expect("the real auth chain assembles");
    let answer = prepare(&chain, Some("not-a-recognized-credential")).await;
    assert!(
        denied(&answer),
        "an unrecognized credential must be denied by a configured chain, got {}",
        shown(&answer)
    );
    let answer = prepare(&chain, None).await;
    assert!(
        denied(&answer),
        "no credential at all must be denied by a configured chain, got {}",
        shown(&answer)
    );
    let answer = prepare(&chain, Some("not-a-grp")).await;
    assert!(
        denied(&answer),
        "the old unrecognized admin credential is refused by the real OIDC product, got {}",
        shown(&answer)
    );
    for presented in [Some("Bearer tok3"), None, Some("")] {
        let answer = prepare(&chain, presented).await;
        assert!(
            denied(&answer),
            "{presented:?} must not verify, got {}",
            shown(&answer)
        );
    }
}

/// 1.6: nothing is an open relay by omission. An empty chain is refused; the open front door is
/// named, `chain: [anonymous]`, and admits every caller as the principal `anonymous`, whatever it
/// presents (the open relay reads no credential).
#[tokio::test]
async fn test_empty_chain_is_open_front_door() {
    let opened = open(
        "auth-ordinary-chain-test_empty_chain_is_open_front_door",
        Vec::new(),
    )
    .await;
    assert_eq!(
        opened.chain(&[]).err().as_deref(),
        Some(busbar_kernel::auth::native_chain::EMPTY_CHAIN_REFUSED),
        "an empty chain is no open door: it is refused"
    );
    let relay = opened
        .chain(&["anonymous"])
        .expect("the named open relay assembles");
    assert!(relay.is_open());
    for presented in [None, Some("anything"), Some("Bearer anything")] {
        match prepare(&relay, presented).await {
            NativePreparedAnswer::Identity(identified) => {
                assert!(identified.is_anonymous(), "{presented:?}");
                assert_eq!(identified.identity().subject(), "anonymous");
            }
            other => panic!(
                "the open relay admits {presented:?} as anonymous, got {}",
                shown(&other)
            ),
        }
    }
}

#[tokio::test]
async fn test_keys_in_chain_sets_flag_not_module() {
    let module = oidc_module();
    let opened = open(
        "auth-ordinary-chain-test_keys_in_chain_sets_flag_not_module",
        vec![(module.as_str(), common::credentials::settings(AUDIENCE))],
    )
    .await;
    let keys = opened
        .chain(&["keys"])
        .expect("the real auth chain assembles");
    assert!(keys.admits_keys(), "chain: [keys] must admit keys");
    assert!(keys.matches_names(&["keys".into()]));
    assert!(!keys.is_open());
    assert!(
        keys.carriers().next().is_none(),
        "keys is engine-handled, never an opened instance"
    );

    assert_eq!(
        opened.chain(&[]).err().as_deref(),
        Some(busbar_kernel::auth::native_chain::EMPTY_CHAIN_REFUSED),
        "an empty chain must not claim keys: it is refused"
    );
    let relay = opened
        .chain(&["anonymous"])
        .expect("the named open relay assembles");
    assert!(!relay.admits_keys(), "the open relay must not claim keys");
    assert!(relay.carriers().next().is_none());
    assert!(relay.is_open());

    let both = opened
        .chain(&["keys", module.as_str()])
        .expect("the real auth chain assembles");
    assert!(both.admits_keys());
    assert!(
        both.carriers()
            .any(|carrier| carrier.eq_ignore_ascii_case("authorization")),
        "the OIDC instance is the chain's one opened member"
    );
    assert!(both.matches_names(&[module.as_str().into(), "keys".into()]));
    assert!(both.matches_names(&["keys".into(), module.as_str().into()]));
    assert!(
        !both.matches_names(&[module.as_str().into()]),
        "a chain naming keys is never the chain without it"
    );
    assert!(!both.is_open());
    let reversed = opened
        .chain(&[module.as_str(), "keys"])
        .expect("the real auth chain assembles");
    assert!(reversed.matches_names(&["keys".into(), module.as_str().into()]));
    assert_eq!(reversed.admits_keys(), both.admits_keys());
    let token = common::credentials::token_for("dev", &["dev"], AUDIENCE);
    let answer = prepare(&both, Some(&bearer(&token))).await;
    assert!(
        matches!(&answer, NativePreparedAnswer::Identity(identified) if identified.provider() == module),
        "the OIDC member verifies its token beside keys, got {}",
        shown(&answer)
    );
    let answer = prepare(&both, Some("Bearer wrong")).await;
    assert!(denied(&answer), "still fail-closed, got {}", shown(&answer));
}

#[tokio::test]
async fn test_auth_middleware_debug_redacts_tokens() {
    let module = oidc_module();
    let opened = open(
        "auth-ordinary-chain-test_auth_middleware_debug_redacts_tokens",
        vec![(module.as_str(), common::credentials::settings(AUDIENCE))],
    )
    .await;
    let chain = opened
        .chain(&["keys", module.as_str()])
        .expect("the real auth chain assembles");
    let token = common::credentials::token_for("dev", &["dev"], AUDIENCE);
    let NativePreparedAnswer::Identity(identified) = prepare(&chain, Some(&bearer(&token))).await
    else {
        panic!("the OIDC member verifies its token");
    };
    let dbg = format!("{identified:?}");
    assert!(
        !dbg.contains(token.as_str()) && !dbg.contains(identified.identity().subject()),
        "a verified identity's Debug printed the credential or the principal: {dbg}"
    );
    for forbidden in ["token", "secret", "credential"] {
        assert!(
            !dbg.to_ascii_lowercase().contains(forbidden),
            "a verified identity's Debug printed an unexpected field '{forbidden}': {dbg}"
        );
    }

    // The kernel's own chain, the built-in member's flag, reports its shape and nothing else.
    let registry =
        busbar_kernel::preflight::linked().expect("the actual root registry is installed");
    let mut cfg = busbar_kernel::config::AuthCfg::default_none();
    cfg.chain = vec![busbar_kernel::config::AuthChainEntry::bare(
        busbar_kernel::config::KEYS_MODULE,
    )];
    let mw = AuthMiddleware::new(
        &cfg,
        &registry,
        &busbar_kernel::config::secret::SecretResolver::builtins_only(),
    )
    .expect("the real auth chain constructs");
    let dbg = format!("{mw:?}");
    assert!(
        dbg.contains("chain_len"),
        "AuthMiddleware Debug should report the chain length: {dbg}"
    );
    assert!(
        dbg.contains("keys_in_chain"),
        "AuthMiddleware Debug should report the keys flag: {dbg}"
    );
    for forbidden in ["token", "secret", "credential"] {
        assert!(
            !dbg.to_ascii_lowercase()
                .replace("keys_in_chain", "")
                .contains(forbidden),
            "AuthMiddleware Debug printed an unexpected field '{forbidden}': {dbg}"
        );
    }
}

#[tokio::test]
async fn a_keys_only_chain_is_not_an_open_front_door() {
    let module = oidc_module();
    // No token is verified here: the case does not take the key-set precondition.
    let opened = open_with(
        "auth-ordinary-chain-a_keys_only_chain_is_not_an_open_front_door",
        vec![(module.as_str(), common::credentials::settings(AUDIENCE))],
        false,
    )
    .await;
    let keys = opened
        .chain(&["keys"])
        .expect("the real auth chain assembles");
    assert!(
        keys.admits_keys(),
        "precondition: keys is the chain's member"
    );
    assert!(
        keys.carriers().next().is_none(),
        "precondition: keys opens no instance"
    );
    assert!(
        !keys.is_open(),
        "chain: [keys] authenticates, so the front door is CLOSED — reporting it open grants \
         every caller the open relay's principal"
    );
    let answer = prepare(&keys, None).await;
    assert!(
        denied(&answer),
        "a keys-only chain admits no caller presenting nothing, got {}",
        shown(&answer)
    );

    let relay = opened
        .chain(&["anonymous"])
        .expect("the named open relay assembles");
    assert!(
        relay.is_open(),
        "no module and no keys arm, only anonymous, IS the open door"
    );

    let both = opened
        .chain(&["keys", module.as_str()])
        .expect("the real auth chain assembles");
    assert!(
        !both.is_open(),
        "an opened module closes the door regardless"
    );
}

#[tokio::test]
async fn a_verified_oidc_role_is_bound_under_the_provider_name() {
    let opened = open(
        "auth-ordinary-chain-a_verified_oidc_role_is_bound_under_the_provider_name",
        vec![("idp", common::credentials::settings(AUDIENCE))],
    )
    .await;
    let chain = opened
        .chain(&["idp"])
        .expect("the actual named provider assembles");
    let token = common::credentials::token_for("alice", &["platform"], AUDIENCE);
    match prepare(&chain, Some(&bearer(&token))).await {
        NativePreparedAnswer::Identity(identified) => {
            assert_eq!(identified.provider(), "idp");
            assert_eq!(identified.identity().subject(), principal("alice"));
            assert_eq!(
                identified.identity().groups().collect::<Vec<_>>(),
                vec!["platform"]
            );
        }
        other => panic!("expected an identity, got {}", shown(&other)),
    }
    let again = prepare(&chain, Some(&bearer(&token))).await;
    assert!(
        matches!(again, NativePreparedAnswer::Identity(_)),
        "the verified token verifies again, got {}",
        shown(&again)
    );
    assert!(!chain.is_open());
}

/// The verifier's network need is core's key-set refresh on the request path: the instance opens
/// with no key set (its warm-up is refused on the wire), so the first verification answers
/// KEYS_STALE and core refreshes through the held relay before asking again.
#[test]
fn a_slow_auth_door_does_not_park_the_reactor() {
    use std::io::{Read, Write};
    use std::net::{Shutdown, TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    /// Copy `from` into `to` until `from` ends, counting the bytes. A side that closes abortively
    /// once its exchange is done (a TLS client dropping its socket with the issuer's last record
    /// unread resets it) ends the copy as an orderly end would; any other error is a failure.
    fn relay(from: &mut impl Read, to: &mut impl Write, what: &str) -> u64 {
        let closed = |error: &std::io::Error| {
            matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::BrokenPipe
            )
        };
        let mut buf = [0u8; 8192];
        let mut count = 0u64;
        loop {
            let read = match from.read(&mut buf) {
                Ok(0) => return count,
                Ok(read) => read,
                Err(error) if closed(&error) => return count,
                Err(error) => panic!("{what}: {error:?}"),
            };
            match to.write_all(&buf[..read]) {
                Ok(()) => count += read as u64,
                Err(error) if closed(&error) => return count,
                Err(error) => panic!("{what}: {error:?}"),
            }
        }
    }

    let mut settings = common::credentials::settings(AUDIENCE);
    let target = settings["jwks_url"]
        .as_str()
        .unwrap()
        .strip_prefix("https://")
        .expect("the existing issuer uses real TLS")
        .split_once('/')
        .unwrap()
        .0
        .parse()
        .expect("the issuer endpoint is an actual loopback socket");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind the one-connection external peer");
    listener.set_nonblocking(true).unwrap();
    settings.insert(
        "jwks_url".into(),
        serde_json::json!(format!("https://{}/jwks", listener.local_addr().unwrap())),
    );
    let token = common::credentials::token_for("alice", &["platform"], AUDIENCE);
    let warmed = Arc::new(AtomicBool::new(false));
    let refused_warm_ups = Arc::new(AtomicUsize::new(0));
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    // The boot runtime the instance opens on and its network runs on, kept for the whole case.
    let boot = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("the boot runtime");

    std::thread::scope(|peers| {
        let wire = {
            let warmed = Arc::clone(&warmed);
            let refused_warm_ups = Arc::clone(&refused_warm_ups);
            peers.spawn(move || {
                // Until the instance has opened, every connection is its warm-up: closed
                // unanswered, so it opens holding no key set. The first one after is the refresh.
                let accept_deadline = Instant::now() + Duration::from_secs(60);
                let mut downstream = loop {
                    match listener.accept() {
                        Ok((socket, _)) if !warmed.load(Ordering::Acquire) => {
                            refused_warm_ups.fetch_add(1, Ordering::AcqRel);
                            drop(socket);
                        }
                        Ok((socket, _)) => break socket,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            assert!(
                                Instant::now() < accept_deadline,
                                "the actual verifier must connect"
                            );
                            std::thread::sleep(Duration::from_millis(2));
                        }
                        Err(error) => panic!("actual peer accept failed: {error}"),
                    }
                };
                downstream.set_nonblocking(false).unwrap();
                downstream
                    .set_read_timeout(Some(Duration::from_secs(10)))
                    .unwrap();
                downstream
                    .set_write_timeout(Some(Duration::from_secs(10)))
                    .unwrap();
                let mut first = [0u8; 1];
                downstream
                    .read_exact(&mut first)
                    .expect("the actual verifier starts TLS");
                let entered = Instant::now();
                entered_tx.send(entered).unwrap();
                release_rx
                    .recv_timeout(Duration::from_secs(10))
                    .expect("release the actual pending VERIFY after the unrelated probe");
                if let Some(remaining) = Duration::from_secs(3).checked_sub(entered.elapsed()) {
                    std::thread::sleep(remaining);
                }
                let held = entered.elapsed();
                let mut upstream = TcpStream::connect_timeout(&target, Duration::from_secs(5))
                    .expect("connect the existing actual TLS/JWKS issuer");
                upstream
                    .set_read_timeout(Some(Duration::from_secs(10)))
                    .unwrap();
                upstream
                    .set_write_timeout(Some(Duration::from_secs(10)))
                    .unwrap();
                upstream
                    .write_all(&first)
                    .expect("forward the held TLS byte unchanged");
                let mut downstream_read = downstream.try_clone().unwrap();
                let mut upstream_write = upstream.try_clone().unwrap();
                let (client_bytes, issuer_bytes) = std::thread::scope(|copies| {
                    let forward = copies.spawn(move || {
                        let count = relay(
                            &mut (&mut downstream_read).take(64 * 1024),
                            &mut upstream_write,
                            "forward actual client TLS bytes",
                        );
                        let _ = upstream_write.shutdown(Shutdown::Write);
                        assert!(count < 64 * 1024, "client wire overflow is a failure");
                        count + 1
                    });
                    let count = relay(
                        &mut (&mut upstream).take(64 * 1024 + 1),
                        &mut downstream,
                        "forward actual issuer TLS bytes",
                    );
                    let _ = downstream.shutdown(Shutdown::Both);
                    assert!(count <= 64 * 1024, "issuer wire overflow is a failure");
                    (forward.join().expect("the owned forwarder joins"), count)
                });
                (held, client_bytes, issuer_bytes)
            })
        };
        let opened = boot.block_on(open_with(
            "auth-real-pending-jwks",
            vec![("slow-idp", settings)],
            false,
        ));
        warmed.store(true, Ordering::Release);
        let chain = opened
            .chain(&["slow-idp"])
            .expect("the actual OIDC verifier's chain assembles");

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("the one-worker runtime");
        let presented = request(Some(&bearer(&token)));
        let verify = runtime.spawn({
            let chain = Arc::clone(&chain);
            async move { chain.prepare_snapshot(cx(), presented).await }
        });
        entered_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("the real verifier reaches its actual TLS/JWKS need");
        let pending_before_probe = !verify.is_finished();
        let (probe_tx, probe_rx) = std::sync::mpsc::channel();
        runtime.spawn(async move {
            let _ = probe_tx.send("healthz ok");
        });
        let served = probe_rx.recv_timeout(Duration::from_secs(2));
        let pending_after_probe = !verify.is_finished();
        release_tx
            .send(())
            .expect("release the owned external peer");
        let verdict = runtime
            .block_on(async {
                tokio::time::timeout(Duration::from_secs(10), verify)
                    .await
                    .expect("the released actual verify completes")
                    .expect("the actual verify task joins")
            })
            .expect("the actual chain answers");
        let (held, client_bytes, issuer_bytes) = wire.join().expect("the owned wire peer joins");
        assert!(
            refused_warm_ups.load(Ordering::Acquire) >= 1,
            "the actual instance tried its key set on the wire when it opened"
        );
        assert!(
            matches!(served, Ok("healthz ok")),
            "the one worker serves while the actual OIDC verifier awaits JWKS: {served:?}"
        );
        assert!(
            pending_before_probe && pending_after_probe,
            "the unrelated job must be observed during actual verifier Pending"
        );
        assert!(
            held >= Duration::from_secs(3),
            "the real network need stayed held for three seconds"
        );
        assert!(
            client_bytes > 1 && issuer_bytes > 0,
            "actual TLS request and response bytes crossed"
        );
        assert!(
            matches!(&verdict, NativePreparedAnswer::Identity(identified)
            if identified.provider() == "slow-idp" && identified.identity().subject() == principal("alice")),
            "only the genuine signed token/real JWKS response qualifies the completion, got {}",
            shown(&verdict)
        );
        drop(runtime);
        drop(opened);
    });
}
