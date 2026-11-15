// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The issuer built from a whole configuration over a node: which audiences it serves, when it stays dormant, the
//! rotation of its at-rest key, and which later configurations need a restart.

use std::path::PathBuf;
use std::sync::Arc;

use busbar_config::Settled;
use busbar_engine::pipeline::Door as _;
use busbar_engine::snapshot::{Route, Snapshot};
use busbar_engine::store::CoreStore;
use busbar_engine::{Node, Serving};
use busbar_host::kinds::Plane;
use busbar_host::{admit, Linked};
use oauth_as::store::Storage as _;

use super::shared_tests::{bare_request, fixture, held_token, parts, runtime};
use super::{build, restart_reason, Issuer, JWKS_PATH};

mod idle_plane {
    use busbar_plugin_sdk::fail::Fail;
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plane::{self as p, tag as pt, PlaneReq, Target};
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::Out;
    use busbar_plugin_sdk::types::Bytes;
    use busbar_plugin_sdk::Plane;

    pub struct Idle;
    pub struct Sess;

    impl Open for Idle {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(Idle)
        }
        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }
        fn describe(d: &mut Describe<'_>) {
            d.methods(p::M_REQUEST | p::M_UPSTREAM | p::M_PIECE | p::M_END)
                .schema(r#"{"type":"object"}"#)
                .item_text(pt::D_ROOT_TERM, "widgets");
        }
    }

    impl Plane for Idle {
        type Session = Sess;

        fn request(
            &self,
            _h: &Host,
            _req: &PlaneReq<'_>,
            _body: Bytes<'_>,
            _out: &mut Out<'_>,
        ) -> Result<Sess, Fail> {
            Ok(Sess)
        }

        fn upstream(
            &self,
            _h: &Host,
            _s: &mut Sess,
            _target: &Target<'_>,
            _out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            Ok(())
        }

        fn piece(
            &self,
            _h: &Host,
            _s: &mut Sess,
            _from: u32,
            _exchange: u32,
            _flags: u32,
            _bytes: Bytes<'_>,
            _out: &mut Out<'_>,
        ) -> Result<(), Fail> {
            Ok(())
        }

        fn end(&self, _h: &Host, _s: Sess, _out: &mut Out<'_>) -> Result<(), Fail> {
            Ok(())
        }
    }

    busbar_plugin_sdk::plugin!(Plane, Idle, name: "admin-issuer-idle-plane");
}

/// The plane `widgets` serving one route per entry of `audiences`, bound to it as a compiled route is.
fn serving(audiences: &[Option<&str>]) -> Serving {
    let linked = Linked {
        alias: "admin-issuer-idle-plane",
        plugin: &idle_plane::PLUGIN,
    };
    let image = admit(linked, 0).expect("the plane is admitted");
    let accept = busbar_host::egress::Accept::default();
    let plane = Plane::open(&image, "idle-plane", b"{}", None, accept).expect("the plane opens");
    let route = |(id, audience): (u32, &Option<&str>)| Route {
        id,
        audience: audience.map(str::to_owned),
        ..Route::default()
    };
    let snapshot = Snapshot {
        term: "widgets".to_owned(),
        routes: (1..).zip(audiences).map(route).collect(),
        ..Snapshot::default()
    };
    Serving::new(snapshot, plane, parts::transport())
}

/// A signing secret in its own file, removed when dropped.
struct Secret(PathBuf);

impl Secret {
    fn new(tag: &str, byte: &str) -> Self {
        let name = format!("busbar-issuer-{}-{tag}.key", std::process::id());
        let path = std::env::temp_dir().join(name);
        std::fs::write(&path, byte.repeat(32)).expect("the secret is written");
        Self(path)
    }

    fn reference(&self) -> String {
        format!("{{file: \"{}\"}}", self.0.display())
    }
}

impl Drop for Secret {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// A configuration of `public_url` and `auth`'s extra lines, ending in `tail`.
fn settled(public_url: &str, signing: &str, tail: &str) -> Settled {
    let text = format!(
        "config_version: 1\npublic_url: \"{public_url}\"\nstore: {{module: memory}}\n\
         auth:\n  chain: [anonymous]\n  signing_key: {signing}\n{tail}"
    );
    busbar_config::load::read(&text).expect("the configuration settles")
}

fn node(audiences: &[Option<&str>], store: &Arc<CoreStore>) -> Node {
    Node::new(vec![serving(audiences)]).storing(Some(Arc::clone(store)))
}

fn issuer(settled: &Settled, node: &Node) -> Arc<Issuer> {
    build(settled, node, false)
        .expect("the issuer builds")
        .expect("the issuer serves")
}

/// The key set the issuer publishes.
fn jwks(issuer: &Issuer) -> String {
    let request = bare_request();
    let answer = issuer.answer("GET", JWKS_PATH, &request);
    let answer = answer.expect("the key set is the issuer's path");
    let opened = runtime().block_on(answer);
    assert_eq!(opened.status, 200, "{}", opened.body);
    opened.body
}

#[test]
fn every_audience_a_served_route_is_bound_to_is_issued_for() {
    let key = Secret::new("audiences", "11");
    let (store, _held) = fixture::store("boot-audiences");
    // No route states an audience in the document: these are the plane's own, as compiled.
    let served = [
        Some("https://a.example/api"),
        None,
        Some("https://b.example/x"),
    ];
    let node = node(&served, &store);
    let settled = settled("https://a.example", &key.reference(), "issuer: {}\n");
    let issuer = issuer(&settled, &node);
    assert_eq!(
        issuer.issues_for("https://a.example/api"),
        Some("https://a.example")
    );
    assert_eq!(
        issuer.issues_for("https://b.example/x"),
        Some("https://a.example")
    );
    assert_eq!(issuer.issues_for("https://c.example"), None);
}

#[test]
fn rotating_the_at_rest_key_keeps_the_signing_key_and_every_record() {
    let (old, new) = (Secret::new("old", "22"), Secret::new("new", "33"));
    let (store, _held) = fixture::store("boot-rotation");
    let node = node(&[Some("https://rotate.example/api")], &store);
    let url = "https://rotate.example";
    let first = issuer(&settled(url, &old.reference(), "issuer: {}\n"), &node);
    let published = jwks(&first);
    runtime().block_on(async {
        let token = held_token("at-before-rotation", None);
        let kept = first.server.store().put_token(token).await;
        assert!(kept.expect("kept").is_applied());
    });
    drop(first);

    let both = format!(
        "  signing_keys_verify_only: [{}]\nissuer: {{}}\n",
        old.reference()
    );
    let rotated = issuer(&settled(url, &new.reference(), &both), &node);
    assert_eq!(jwks(&rotated), published, "the kept key signs on");
    runtime().block_on(async {
        let held = rotated.verify("at-before-rotation").await;
        assert!(held.expect("read").is_some());
        let now = rotated.server.store().clock().await.expect("clock");
        let swept = rotated.server.store().sweep_expired(now).await;
        swept.expect("swept");
    });
    drop(rotated);

    // The old key is gone from the configuration: everything was sealed again under the new one.
    let after = issuer(&settled(url, &new.reference(), "issuer: {}\n"), &node);
    assert_eq!(jwks(&after), published);
    runtime().block_on(async {
        let held = after.verify("at-before-rotation").await;
        assert!(held.expect("read").is_some());
    });
}

#[test]
fn only_a_written_block_refuses_boot_over_a_kept_key_that_does_not_open() {
    let (old, new) = (Secret::new("lost", "44"), Secret::new("found", "55"));
    let (store, _held) = fixture::store("boot-unreadable");
    let node = node(&[Some("https://lost.example/api")], &store);
    let url = "https://lost.example";
    issuer(&settled(url, &old.reference(), "issuer: {}\n"), &node);

    let refused = build(
        &settled(url, &new.reference(), "issuer: {}\n"),
        &node,
        false,
    );
    let why = refused.expect_err("a written block that cannot be served refuses boot");
    assert!(why.contains("signing_keys_verify_only"), "{why}");
    // A bare key is no block, exactly as an absent one.
    for unwritten in ["", "issuer:\n"] {
        let settled = settled(url, &new.reference(), unwritten);
        let built = build(&settled, &node, false).expect("boot goes on");
        assert!(built.is_none(), "the issuer stays dormant");
        // A restart would meet the same failure, so no reload is held back for it.
        assert_eq!(restart_reason(None, &settled, &node.servings()), None);
    }
}

#[test]
fn a_changed_identity_or_audience_set_needs_a_restart() {
    let key = Secret::new("restart", "66");
    let (store, _held) = fixture::store("boot-restart");
    let (a, b) = ("https://re.example/api", "https://re.example/other");
    let node = node(&[Some(a), Some(b)], &store);
    let at = |url: &str| settled(url, &key.reference(), "");
    let same = at("https://re.example");
    let issuer = issuer(&same, &node);
    let running = Some(&*issuer);

    let reordered = [serving(&[Some(b), None, Some(a), Some(a)])];
    assert_eq!(restart_reason(running, &same, &reordered), None);
    let fewer = [serving(&[Some(a)])];
    let more = [serving(&[Some(a), Some(b), Some("https://re.example/c")])];
    for changed in [&fewer, &more] {
        let why = restart_reason(running, &same, changed).expect("a restart is needed");
        assert!(why.contains("audience"), "{why}");
    }
    let moved = restart_reason(running, &at("https://moved.example"), &reordered);
    assert!(moved.is_some_and(|why| why.contains("public_url")));

    // Dormant at boot: a configuration the issuer would serve wakes it, one it would not does not.
    assert!(restart_reason(None, &same, &fewer).is_some());
    assert_eq!(restart_reason(None, &same, &[serving(&[None])]), None);
    let keyless = settled("https://re.example", "none", "");
    assert_eq!(restart_reason(None, &keyless, &fewer), None);
}

#[test]
fn debug_is_what_boot_computed() {
    let key = Secret::new("debug", "77");
    let (store, _held) = fixture::store("boot-debug");
    let node = node(&[Some("https://debug.example/api")], &store);
    let quiet = settled("https://debug.example", &key.reference(), "log: debug\n");
    for debug in [false, true] {
        let built = build(&quiet, &node, debug)
            .expect("builds")
            .expect("serves");
        assert_eq!(built.debug, debug);
    }
}
