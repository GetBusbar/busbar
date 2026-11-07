// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What the `/auth` credential endpoints answer and record: a refusal by policy, a claim the Store cannot judge, the
//! key an exchange mints, what a delegate may ask for, and a revoke the Store did not keep.

use super::*;
use crate::authn::{Chain, Held, Link, Mint};
use crate::journal::fixture;
use crate::pipeline::{emitted, GroupTree};
use crate::tokens::{testing, Signer};
use busbar_config::{Binding, Ceiling, Delegated, Minting};
use busbar_host::carriers::{Exchange as _, Request};
use busbar_plugin_sdk::fail::{failed, Fail};
use busbar_plugin_sdk::records::{tag as g, Records, Reply, Writer as _};
use std::sync::{Arc, Mutex};
use std::thread::ThreadId;

const SECRET: [u8; 32] = [7; 32];

/// What a caller was told.
#[derive(Default)]
struct Told {
    status: u16,
    head: Vec<u8>,
    body: Vec<u8>,
}

impl Told {
    fn field(&self, name: &str) -> Option<String> {
        let mut pairs = Records::new(&self.head)
            .flatten()
            .filter(|r| r.tag == g::PAIR)
            .filter_map(|r| r.pair().ok());
        let found = pairs.find(|(field, _)| *field == name);
        found.map(|(_, value)| String::from_utf8_lossy(value).into_owned())
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

impl Respond for Told {
    fn emit(&mut self, pieces: u32, _arg: u32, parts: &[&[u8]]) -> Result<(), String> {
        let (status, body) = emitted(pieces, parts);
        if let (Some(status), Some(head)) = (status, parts.first()) {
            (self.status, self.head) = (status, head.to_vec());
        }
        self.body.extend_from_slice(body.unwrap_or_default());
        Ok(())
    }

    async fn flush(&mut self) -> Result<(), String> {
        Ok(())
    }

    fn cut(&mut self) {}
}

/// Every group stands: it notes the thread each mint ran on.
#[derive(Debug, Default)]
struct Flat(Mutex<Option<ThreadId>>);

impl GroupTree for Flat {
    fn with_leaf(
        &self,
        _leaf: &str,
        _parent: &str,
        _keys: &crate::Keys,
        run: &mut dyn FnMut(Option<crate::store::HostCasGuard<'_>>) -> Result<(), SelfMint>,
    ) -> Result<(), SelfMint> {
        *crate::lock_of(&self.0) = Some(std::thread::current().id());
        run(None)
    }
}

/// A node whose `okta` identities of the role `eng` may mint a key of their own under the team `core`, over one tree.
fn self_serving() -> (Node, Arc<Flat>) {
    let (node, tree) = (ungrouped(), Arc::new(Flat::default()));
    node.grouping(&tree);
    (node, tree)
}

/// [`self_serving`] before a group tree is open.
fn ungrouped() -> Node {
    let node = Node::default().signing(Signer::of_secret(&SECRET).expect("signs"));
    node.rebind(&[Binding {
        member: "okta".to_owned(),
        role: "eng".to_owned(),
        grants: vec![("allowed_pools".to_owned(), vec!["e2e".to_owned()])],
        group: Some("core".to_owned()),
        admin_scope: None,
    }]);
    node.remint(Minting {
        teams: vec![("okta".to_owned(), "eng".to_owned(), "core".to_owned())],
        public_url: Some("https://gw.example".to_owned()),
        ..Minting::default()
    });
    node
}

fn alice(roles: &[&str], replay: Option<(Vec<u8>, u64)>) -> Principal {
    Principal::Identity {
        provider: "okta".to_owned(),
        subject: "alice".to_owned(),
        operator: false,
        roles: roles.iter().map(|r| (*r).to_owned()).collect(),
        replay,
        facts: busbar_host::kinds::Facts::default(),
    }
}

fn exchanged(node: &Node, who: &Principal) -> Told {
    let mut told = Told::default();
    fixture::run(exchange(node, who, &mut told));
    told
}

/// An audit row's resource, outcome and principal.
fn told_by(row: &json::Value) -> [String; 3] {
    let text = |field: &str| row[field].as_str().unwrap_or("").to_owned();
    ["resource", "outcome", "principal"].map(text)
}

/// What each `self_serve.mint` row of `node` tells, sorted.
fn recorded(node: &Node) -> Vec<[String; 3]> {
    let page = node.ledger().audit("action=self_serve.mint&limit=100");
    let doc = json::parse_value(page.expect("a page").as_bytes()).expect("JSON");
    let rows = doc["items"].as_array().expect("items");
    let mut told: Vec<_> = rows.iter().map(told_by).collect();
    told.sort();
    told
}

/// Makes every later commit to the store fail with its answer unknown.
fn fail_commits(held: &fixture::Held) {
    crate::lock_of(held).on_commit = Some(Box::new(move |_| {
        let why = "the fixture store is away";
        Some(Err(Fail::failed_because(failed::F_UNAVAILABLE, why)))
    }));
}

#[test]
fn a_mint_refused_by_policy_is_recorded_once_and_its_repeats_are_counted() {
    let (node, _tree) = self_serving();
    for _ in 0..3 {
        let told = exchanged(&node, &alice(&[], None));
        assert_eq!(told.status, 403, "{}", told.text());
    }
    node.sweep_unverified(true);
    let row = |on: &str| [on, "rejected", "okta:alice"].map(str::to_owned);
    let expected = [
        row("exchange:okta#unbound"),
        row("exchange:okta#unbound;suppressed=2"),
    ];
    assert_eq!(recorded(&node), expected);
}

#[test]
fn a_claim_the_store_cannot_judge_is_unavailable_and_not_a_replay() {
    let (node, _tree) = self_serving();
    let (store, held) = fixture::store("exchange-replay");
    node.keys().attach_store(store).expect("attach");
    let who = alice(&["eng"], Some((b"jti".to_vec(), 60)));

    fail_commits(&held);
    let told = exchanged(&node, &who);
    assert_eq!(told.status, 503, "{}", told.text());
    assert_eq!(told.field("retry-after").as_deref(), Some("1"));

    crate::lock_of(&held).on_commit = None;
    let told = exchanged(&node, &who);
    assert_eq!(told.status, 200, "it was given back: {}", told.text());

    let told = exchanged(&node, &who);
    assert_eq!(told.status, 401, "{}", told.text());
    let lost = ["exchange:okta#replay_lost", "rejected", "okta:alice"].map(str::to_owned);
    assert!(recorded(&node).contains(&lost), "{:?}", recorded(&node));
}

#[test]
fn a_credential_is_not_spent_where_no_group_tree_is_open() {
    let (node, who) = (ungrouped(), alice(&["eng"], Some((b"jti".to_vec(), 60))));
    let told = exchanged(&node, &who);
    assert_eq!(told.status, 500, "{}", told.text());
    let tree = Arc::new(Flat::default());
    node.grouping(&tree);
    let told = exchanged(&node, &who);
    assert_eq!(told.status, 200, "it was never claimed: {}", told.text());
}

#[test]
fn a_mint_runs_off_the_requests_worker_and_is_recorded_once() {
    let (node, tree) = self_serving();
    let told = exchanged(&node, &alice(&["eng"], None));
    assert_eq!(told.status, 200, "{}", told.text());
    let ran_on = *crate::lock_of(&tree.0);
    assert!(
        ran_on.is_some_and(|at| at != std::thread::current().id()),
        "its Store writes would hold the worker"
    );

    let doc = json::parse_value(&told.body).expect("JSON");
    let text = |field: &str| doc[field].as_str().unwrap_or("").to_owned();
    assert!(text("api_key").starts_with("bbk_"), "{}", told.text());
    assert_eq!(text("base_url"), "https://gw.example");
    assert_eq!(text("group"), "user:alice");
    assert!(doc["exp"].as_u64().is_some_and(|at| at > now_s()));
    let on = format!("key:{}", text("key_id"));
    let row = [on.as_str(), "applied", "okta:alice"].map(str::to_owned);
    assert_eq!(recorded(&node), [row]);
}

#[test]
fn a_grant_that_names_nothing_is_within_every_ceiling() {
    let listed = |names: &[&str]| names.iter().map(|n| (*n).to_owned()).collect::<Vec<_>>();
    let cap = Ceiling {
        grants: vec![("allowed_pools".to_owned(), listed(&["p"]))],
        ..Ceiling::default()
    };
    let within = |tools: &[&str]| {
        let pools = ("allowed_pools", listed(&["p"]));
        let stated = [pools, ("allowed_tools", listed(tools))];
        grants_within(&[&cap], &crate::grants::Grants::stated(stated))
    };
    assert!(within(&[]), "it reaches nothing");
    assert!(!within(&["t"]), "no held ceiling names the grant");
}

#[test]
fn a_delegate_request_with_no_credential_is_not_told_its_token_is_invalid() {
    let mut told = Told::default();
    delegate(&Node::default(), &Principal::Anonymous, b"{}", &mut told);
    assert_eq!(told.status, 401);
    assert_eq!(told.field("www-authenticate").as_deref(), Some("Bearer"));
}

#[test]
fn a_revoke_with_no_credential_is_not_told_its_token_is_invalid() {
    let mut head = Reply::new();
    head.put_text(g::H_METHOD, "DELETE").expect("fits");
    head.put_text(g::H_PATH, &format!("{DELEGATE}/d1"))
        .expect("fits");
    let request = Request {
        head: head.as_bytes().to_vec(),
        ..Request::default()
    };
    let mut told = Told::default();
    fixture::run(Node::default().serve(&request, &mut told));
    assert_eq!(told.status, 401);
    assert_eq!(told.field("www-authenticate").as_deref(), Some("Bearer"));
}

#[test]
fn an_identity_is_no_caller_of_a_delegate_mint_and_is_told_so() {
    let mut told = Told::default();
    delegate(&Node::default(), &alice(&[], None), b"{}", &mut told);
    assert_eq!(told.status, 403, "{}", told.text());
    let said = r#"{"code":"BUSBAR-4048","error":"foreign authority"}"#;
    assert_eq!(told.text(), said);
    assert_eq!(told.field("www-authenticate"), None);
}

#[test]
fn a_delegate_may_state_its_callers_own_audience_and_no_other() {
    const OWN: &str = "https://gw.example/mcp";
    let (node, _tree) = self_serving();
    let bound = Mint {
        name: "bound".to_owned(),
        audience: Some(OWN.to_owned()),
        ..Mint::default()
    };
    let (key, _) = node.keys().mint(bound).expect("mints");
    node.remint(Minting {
        delegated: Some(Delegated {
            ids: vec![key.id.clone()],
            max_depth: 1,
            ..Delegated::default()
        }),
        ..Minting::default()
    });
    let held = Held {
        g: String::new(),
        exp: u64::MAX,
    };
    // It asks for no scope, which is judged after the audience.
    let refused_with = |audience: &str| {
        let asked = Asked {
            scopes: Vec::new(),
            ttl_secs: 60,
            audience: Some(audience.to_owned()),
            ceiling: false,
        };
        let minted = mint(&node, (key.id.as_str(), &held), None, &asked, None);
        minted.err().map(|refusal| refusal.1)
    };
    assert_eq!(refused_with(OWN), Some(R_SCOPE_INVALID.1));
    assert_eq!(refused_with("https://other.example"), Some(R_AUDIENCE.1));
}

#[test]
fn a_delegate_of_a_deleted_key_is_refused_without_asking_the_store() {
    let (node, _tree) = self_serving();
    let (store, rows) = fixture::store("delegate-of-a-deleted-key");
    node.keys().attach_store(store).expect("attach");
    let (key, _) = node.keys().mint(Mint::default()).expect("mints");
    node.remint(Minting {
        delegated: Some(Delegated {
            ids: vec![key.id.clone()],
            max_depth: 1,
            ..Delegated::default()
        }),
        ..Minting::default()
    });
    let held = Held {
        g: String::new(),
        exp: u64::MAX,
    };
    let asked = Asked {
        scopes: Vec::new(),
        ttl_secs: 60,
        audience: None,
        ceiling: false,
    };
    node.keys().delete_with(&key.id, None).expect("deletes");
    let reads = crate::lock_of(&rows).count_reads();
    let minted = mint(&node, (key.id.as_str(), &held), None, &asked, None);
    let refused = minted.err().map(|refusal| refusal.1);
    assert_eq!(refused, Some(R_CALLER.1));
    assert_eq!(reads.load(std::sync::atomic::Ordering::SeqCst), 0);
}

#[test]
fn a_revoke_the_store_did_not_keep_says_so() {
    let (node, _tree) = self_serving();
    let node = node.authenticating(Chain(vec![Link::Keys]));
    let (store, held) = fixture::store("exchange-revoke-unkept");
    node.keys().attach_store(store).expect("attach");
    let (key, token) = node.keys().mint(Mint::default()).expect("mints");
    let own = testing::id(&SECRET, &key.id, None, now_s() + 600);

    let mut head = Reply::new();
    head.put_text(g::H_METHOD, "DELETE").expect("fits");
    let path = format!("{DELEGATE}/{own}");
    head.put_text(g::H_PATH, &path).expect("fits");
    let bearer = format!("Bearer {token}");
    head.put_pair(g::PAIR, "authorization", bearer.as_bytes())
        .expect("fits");
    let request = Request {
        head: head.as_bytes().to_vec(),
        ..Request::default()
    };
    fail_commits(&held);
    let mut told = Told::default();
    fixture::run(node.serve(&request, &mut told));
    assert_eq!(told.status, 503, "{}", told.text());
    let said = r#"{"code":"BUSBAR-4059","error":"store unavailable"}"#;
    assert_eq!(told.text(), said);
}
