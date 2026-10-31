// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_plugin_sdk::auth as a;
use busbar_plugin_sdk::fail::Fail;
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::need::{need, ChainBytes};
use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
use busbar_plugin_sdk::records::Reply;

static DEST: std::sync::OnceLock<String> = std::sync::OnceLock::new();
static RESULTS: Mutex<Vec<Result<(), need::NeedErr>>> = Mutex::new(Vec::new());

struct PooledPing;

impl Open for PooledPing {
    async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
        Ok(Self)
    }
    fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
        Ok(())
    }
    fn describe(d: &mut Describe<'_>) {
        d.methods(a::M_OUTBOUND);
        d.schema(r#"{"type":"object"}"#);
    }
}

impl busbar_plugin_sdk::Auth for PooledPing {
    async fn outbound(&self, _h: &'static Host, _req: ChainBytes) -> Result<Reply, Fail> {
        let dest = DEST.get().expect("a listener").as_str();
        let opened = need::open(dest, need::Tls::None, egress::LOOPBACK_ALLOWED)
            .await
            .map_err(|_| Fail::failed(1))?;
        let wrote = need::write(&opened.conn, b"ping").await;
        crate::lock_of(&RESULTS).push(wrote);
        let _ = need::close(opened.conn, true).await;
        Ok(Reply::new())
    }
}

busbar_plugin_sdk::plugin!(Auth, PooledPing, name: "p0-2-runtime-pool");

#[test]
fn a_client_certificate_is_the_secret_its_handle_names() {
    let transport = Arc::new(crate::instance::test_stub::opened("client-certificate"));
    let bound = crate::needs::Opening::new(transport, Arc::new(Outbound::default()), None)
        .holding_all(vec![SecureVec::from(&b"a certificate"[..])])
        .bound("client-certificate", Box::new([]));
    let policy = bound.open_policy();
    let cert = |handle| {
        let held = resolve_tls_materials(&policy, "db.internal", 0, Some(handle));
        held.map(|materials| materials.cert)
    };
    assert_eq!(cert(1), Ok(Some(&b"a certificate"[..])));
    assert_eq!(cert(2), Err(NeedErr::Invalid), "it holds one secret");
}

#[test]
fn p0_2_dead_runtime_socket_is_not_reused_across_runtimes() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let at = listener.local_addr().expect("local addr").to_string();
    let dest = DEST.get_or_init(|| at);
    let server = std::thread::spawn(move || {
        let mut held = Vec::new();
        let _ = listener.set_nonblocking(false);
        for _ in 0..2 {
            if let Ok((mut s, _)) = listener.accept() {
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 4];
                let _ = std::io::Read::read(&mut s, &mut buf);
                held.push(s);
            }
        }
        held
    });
    let flags = need_flag::TLS_NONE | (egress::LOOPBACK_ALLOWED << need_flag::EGRESS_SHIFT);
    let frozen = Endpoint::of(op::OPEN, flags, dest).expect("valid OPEN endpoint");
    let linked = crate::Linked {
        alias: "p0-2-runtime-pool",
        plugin: &PLUGIN,
    };
    let image = crate::admit(linked, 0).expect("admit");
    let auth =
        crate::kinds::Auth::open(&image, "pool-ping", b"{}", None, Accept(Accept::PLAINTEXT))
            .expect("open");
    let transport = Arc::new(crate::instance::test_stub::opened("p0-2-runtime-pool"));
    let outbound = Arc::new(Outbound::default());
    let bound = crate::needs::Opening::new(transport, outbound, None)
        .bound("pool-ping", Box::new([frozen]))
        .accepting(Accept(Accept::PLAINTEXT));
    let target = ("POST", "http://127.0.0.1/");
    let rt1 = crate::rt::current_thread().expect("rt1");
    let first =
        rt1.block_on(auth.outbound(&bound, target, 0, Instant::now() + Duration::from_secs(10)));
    assert!(first.is_ok(), "first runtime call: {:?}", first.err());
    drop(rt1);

    let rt2 = crate::rt::current_thread().expect("rt2");
    let second =
        rt2.block_on(auth.outbound(&bound, target, 0, Instant::now() + Duration::from_secs(10)));
    assert!(second.is_ok(), "second runtime call: {:?}", second.err());
    drop(rt2);

    let results = crate::lock_of(&RESULTS).clone();
    assert_eq!(
        results,
        vec![Ok(()), Ok(())],
        "socket from a dropped runtime must not be handed out dead"
    );
    drop(server);
}

#[test]
fn an_open_lifted_on_loopback_reaches_loopback_alone() {
    let consent = ReachOrigin::parse("tcp://localhost:5432").expect("an exact origin");
    let bound = opening("lifted-open")
        .reaching(vec![consent])
        .bound("lifted-open", Box::new([]));
    let dialled = Endpoint::of(op::OPEN, need_flag::TLS_NONE, "localhost:5432");
    let dialled = dialled.expect("valid OPEN endpoint");
    assert_eq!(
        open_reach(&bound.open_policy(), egress::DEFAULT, &dialled),
        Ok(Reach::Loopback)
    );
}

/// The NEED answers an instance `name` is bound from, over the scripted transport.
fn opening(name: &str) -> crate::needs::Opening {
    let transport = Arc::new(crate::script_tests::opened(name));
    crate::needs::Opening::new(transport, Arc::new(Outbound::default()), None)
}

/// A plugin that makes the one NEED its request names, and what each of them was answered.
mod one_need {
    use super::*;
    use busbar_plugin_sdk::need::TrustHandle;
    use busbar_plugin_sdk::records::Records;

    type Said = Result<(), need::NeedErr>;

    static SAID: Mutex<Vec<(String, Said)>> = Mutex::new(Vec::new());

    struct OneNeed;

    impl Open for OneNeed {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(Self)
        }
        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }
        fn describe(d: &mut Describe<'_>) {
            d.methods(a::M_OUTBOUND);
            d.schema(r#"{"type":"object"}"#);
        }
    }

    impl busbar_plugin_sdk::Auth for OneNeed {
        /// The method is `OPEN`, `GET` a record, or the egress class of a FETCH; the URL is what is dialled.
        async fn outbound(&self, _h: &'static Host, req: ChainBytes) -> Result<Reply, Fail> {
            let req = req.to_vec();
            let text = |tag: u16| {
                let held = Records::new(&req).flatten().find(|rec| rec.tag == tag);
                let body = held.map_or(&[][..], |rec| rec.body);
                String::from_utf8_lossy(body).into_owned()
            };
            let (what, to) = (text(a::tag::O_METHOD), text(a::tag::O_URL));
            let said = match what.as_str() {
                "OPEN" => need::open(&to, need::Tls::None, egress::LOOPBACK_ALLOWED)
                    .await
                    .map(drop),
                "GET" => need::record(need::Record::Get { key: b"key" })
                    .await
                    .map(drop),
                class => {
                    let fetch = need::Fetch {
                        method: "GET",
                        url: &to,
                        headers: &[],
                        body: &[],
                        max_body: 0,
                        trust: TrustHandle::NONE,
                        cert: None,
                        egress: class.parse().expect("an egress class"),
                    };
                    need::fetch(&fetch).await.map(drop)
                }
            };
            crate::lock_of(&SAID).push((format!("{what} {to}"), said));
            Ok(Reply::new())
        }
    }

    busbar_plugin_sdk::plugin!(Auth, OneNeed, name: "one-need");

    /// What the NEED `what` of `to` was answered through `bound`, in a call that has 200 ms.
    async fn answered(bound: &crate::needs::Bound, what: &str, to: &str) -> Option<Said> {
        let linked = crate::Linked {
            alias: "one-need",
            plugin: &PLUGIN,
        };
        let image = crate::admit(linked, 0).expect("admit the stub");
        let auth = crate::kinds::Auth::open(&image, "one-need", b"{}", None, Accept(0))
            .expect("open the stub");
        let until = Instant::now() + Duration::from_millis(200);
        let call = auth.outbound(bound, (what, to), 0, until);
        let ended = tokio::time::timeout(Duration::from_secs(5), call).await;
        assert!(matches!(ended, Ok(Ok(_))), "{what} {to}: ended in its time");
        let key = format!("{what} {to}");
        let said = crate::lock_of(&SAID);
        said.iter()
            .find(|(asked, _)| *asked == key)
            .map(|(_, said)| *said)
    }

    #[tokio::test]
    async fn a_plaintext_fetch_the_instance_did_not_accept_is_audited() {
        crate::needs::tests::listen();
        let bound = opening("one-need-unaccepted").bound("one-need", Box::new([]));
        let class = egress::DEFAULT.to_string();
        let said = answered(&bound, &class, "http://unaccepted.example.com/keys").await;
        assert_eq!(said, Some(Err(need::NeedErr::Denied)));
        assert_eq!(
            crate::needs::tests::heard("unaccepted.example.com"),
            ["plaintext"]
        );
    }

    /// Accepted plaintext leaves this host in neither the open-web nor the loopback-allowed class. The address is of
    /// the discard-only prefix (RFC 6666): the guard takes it for a public one, and nothing answers there.
    #[tokio::test]
    async fn accepted_plaintext_of_two_classes_stays_on_loopback() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let near = format!("http://{}/", listener.local_addr().expect("local addr"));
        let (far, open) = ("http://[100::1]:4318/", "[100::1]:4318");
        // An IPv4-compatible spelling of loopback, which an OS may route off this host.
        let (compat, compat_open) = ("http://[::127.0.0.1]:4318/", "[::127.0.0.1]:4318");
        let flags = need_flag::TLS_NONE | (egress::LOOPBACK_ALLOWED << need_flag::EGRESS_SHIFT);
        let freeze =
            |step: u32, dest: &str| Endpoint::of(step, flags, dest).expect("a valid endpoint");
        let frozen = [
            freeze(op::FETCH, &near),
            freeze(op::FETCH, far),
            freeze(op::FETCH, compat),
            freeze(op::OPEN, open),
            freeze(op::OPEN, compat_open),
        ];
        let consent = ReachOrigin::parse("http://127.0.0.1:*").expect("an exact origin");
        let bound = opening("one-need-accepted")
            .reaching(vec![consent])
            .bound("one-need", Box::new(frozen))
            .accepting(Accept(Accept::PLAINTEXT));
        let web = egress::OPEN_WEB.to_string();
        let loopback = egress::LOOPBACK_ALLOWED.to_string();
        for (what, to) in [
            (&*web, far),
            (&*loopback, far),
            ("OPEN", open),
            (&*loopback, compat),
            ("OPEN", compat_open),
        ] {
            let said = answered(&bound, what, to).await;
            assert_eq!(said, Some(Err(need::NeedErr::Denied)), "{what} {to}");
        }
        // The listener takes the connection and says nothing.
        for what in [&web, &loopback] {
            let said = answered(&bound, what, &near).await;
            assert_eq!(said, Some(Err(need::NeedErr::Timeout)), "{what} {near}");
        }
    }

    /// A store that never answers.
    struct Stuck;

    impl crate::needs::Records for Stuck {
        fn get<'a>(
            &'a self,
            _: &'a str,
            _: &'a str,
            _: &'a [u8],
            _: bool,
        ) -> crate::needs::Answer<'a, Option<SecureVec>> {
            Box::pin(std::future::pending())
        }
        fn put<'a>(
            &'a self,
            _: &'a str,
            _: &'a str,
            _: &'a [u8],
            _: &'a [u8],
            _: u64,
            _: bool,
        ) -> crate::needs::Answer<'a, ()> {
            Box::pin(std::future::pending())
        }
        fn delete<'a>(
            &'a self,
            _: &'a str,
            _: &'a str,
            _: &'a [u8],
        ) -> crate::needs::Answer<'a, ()> {
            Box::pin(std::future::pending())
        }
        fn claim<'a>(
            &'a self,
            _: &'a str,
            _: &'a str,
            _: &'a [u8],
            _: &'a [u8],
            _: u64,
            _: bool,
        ) -> crate::needs::Answer<'a, bool> {
            Box::pin(std::future::pending())
        }
        fn list<'a>(
            &'a self,
            _: &'a str,
            _: &'a str,
            _: &'a [u8],
            _: u32,
        ) -> crate::needs::Answer<'a, Vec<(Vec<u8>, SecureVec)>> {
            Box::pin(std::future::pending())
        }
        fn commit<'a>(
            &'a self,
            _: &'a str,
            _: &'a str,
            _: &'a [u8],
        ) -> crate::needs::Answer<'a, (bool, u32)> {
            Box::pin(std::future::pending())
        }
    }

    #[tokio::test]
    async fn a_record_need_ends_with_its_callers_time() {
        let bound = opening("one-need-stuck")
            .recording(Some(Arc::new(Stuck)))
            .bound("one-need", Box::new([]));
        let said = answered(&bound, "GET", "the stuck store").await;
        assert_eq!(said, Some(Err(need::NeedErr::Timeout)));
    }
}
