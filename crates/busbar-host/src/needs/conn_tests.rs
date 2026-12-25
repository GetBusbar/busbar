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
