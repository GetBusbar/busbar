// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The operator's out-of-band root reaches core's verifier (IF §12.10 TRUST_APPROVAL, §12.14): a plane instance's
//! counterparties carry their `trust.<section key>.<upstream>` approval into a real `CoreTrustBook` over a memory
//! record, so TRUST_VERIFY checks a signature against the root the operator configured, and against nothing else.

use std::sync::{Arc, Mutex};

use base64::Engine as _;
use busbar_contract::crypto::ed25519::SigningKey;
use busbar_kernel::trust::book::TrustBook as Judge;
use busbar_kernel::trust::plane_book::{CoreTrustBook, TrustAudit, AUDIT_TRUST_ROOT_MISSING};
use busbar_kernel::trust::DemotionRecord;
use busbar_plugin_sdk::host_side::caller::{CallStack, Caller, InstanceLimits};
use busbar_plugin_sdk::plane::{SIGNED_MALFORMED_ROOT, SIGNED_NOT_BY_ROOT, SIGNED_VERIFIED};
use busbar_plugin_sdk::types::KindCode;

use busbar_contract::yaml::Value;
use busbar_kernel::config::min3::trust_entries;

use super::*;

const PAYLOAD: &[u8] = br#"{"name":"billing","version":"1"}"#;
/// RFC 8410 SubjectPublicKeyInfo head of an Ed25519 public key.
const KEY_INFO_HEAD: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];

fn key(seed: u8) -> SigningKey {
    SigningKey::from_seed(&[seed; 32]).expect("an Ed25519 seed")
}

/// The key's SubjectPublicKeyInfo, standard base64: what an operator pins as `root.key`.
fn key_info(k: &SigningKey) -> String {
    base64::engine::general_purpose::STANDARD
        .encode([&KEY_INFO_HEAD[..], &k.verifying_key().to_bytes()[..]].concat())
}

/// One JWS signature document (`[{protected, signature}]`) of `payload` by `k`.
fn signed(k: &SigningKey, payload: &[u8]) -> String {
    let url = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let protected = url.encode(br#"{"alg":"EdDSA"}"#);
    let input = format!("{protected}.{}", url.encode(payload));
    let signature = url.encode(k.sign(input.as_bytes()));
    format!(r#"[{{"protected":"{protected}","signature":"{signature}"}}]"#)
}

/// One `trust.<section key>` mapping read from YAML text, as the document reader carries it.
fn written(text: &str) -> BTreeMap<String, Value> {
    busbar_contract::yaml::from_str::<BTreeMap<String, busbar_contract::yaml::UntypedValue>>(text)
        .expect("an approval mapping")
        .into_iter()
        .map(|(upstream, value)| (upstream, value.0))
        .collect()
}

/// `trust.agents` as the operator writes it (`billing` pinned to `k`'s key), read as the configuration read reads it.
fn approvals(k: &SigningKey) -> BTreeMap<String, TrustEntry> {
    trust_entries(
        "agents",
        &written(&format!(
            "billing:\n  root:\n    mechanism: jws_issuer_key\n    key: \"{}\"\n",
            key_info(k)
        )),
    )
    .expect("the approval reads")
}

fn plane() -> Caller<'static> {
    Caller {
        plugin: "plane-under-test",
        kind: KindCode::Plane,
        name: "a2a",
        instance: 1,
        slot: 0,
        chain: 1,
        deadline: std::time::Instant::now() + std::time::Duration::from_secs(30),
        stack: CallStack::default(),
        out_of_process: false,
        mono_ns: 0,
        limits: InstanceLimits::default(),
    }
}

/// A real book over a memory-backed durable record, `a2a` admitted with `entries`.
async fn admitted(
    entries: Vec<(String, busbar_kernel::trust::section::TrustEntry)>,
) -> CoreTrustBook {
    let record = DemotionRecord::default();
    record
        .set_store(crate::root::real_store::core().await)
        .expect("the record attaches to the store");
    let book = CoreTrustBook::new(
        Arc::new(Judge::default()),
        Arc::new(record),
        Arc::new(TrustAudit::tracing()),
        busbar_kernel::store::now_ms,
    );
    book.admit("a2a", entries).await.expect("admitted");
    book
}

/// The `action` of every `busbar::audit` event `body` emits.
fn audited<T>(body: impl FnOnce() -> T) -> (T, Vec<String>) {
    #[derive(Clone, Default)]
    struct Actions(Arc<Mutex<Vec<String>>>);
    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Actions {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _: tracing_subscriber::layer::Context<'_, S>,
        ) {
            if event.metadata().target() != "busbar::audit" {
                return;
            }
            struct Action(Option<String>);
            impl tracing::field::Visit for Action {
                fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
                    if field.name() == "action" {
                        self.0 = Some(value.to_owned());
                    }
                }
                fn record_debug(&mut self, _: &tracing::field::Field, _: &dyn std::fmt::Debug) {}
            }
            let mut action = Action(None);
            event.record(&mut action);
            if let Some(action) = action.0 {
                self.0.lock().unwrap().push(action);
            }
        }
    }
    use tracing_subscriber::layer::SubscriberExt as _;
    let actions = Actions::default();
    let out = tracing::subscriber::with_default(
        tracing_subscriber::registry().with(actions.clone()),
        body,
    );
    let seen = actions.0.lock().unwrap().clone();
    (out, seen)
}

#[tokio::test]
async fn a_configured_root_verifies_its_own_signature_and_no_other() {
    let issuer = key(7);
    let entries = counterparties("agents", ["billing"], Some(&approvals(&issuer)))
        .expect("the approval reads");
    let book = admitted(entries).await;
    let mut named = String::new();
    assert_eq!(
        book.verify(
            &plane(),
            "billing",
            PAYLOAD,
            signed(&issuer, PAYLOAD).as_bytes(),
            &mut named
        ),
        SIGNED_VERIFIED,
        "a payload signed by the pinned key verifies"
    );
    let mut named = String::new();
    assert_eq!(
        book.verify(
            &plane(),
            "billing",
            PAYLOAD,
            signed(&key(8), PAYLOAD).as_bytes(),
            &mut named
        ),
        SIGNED_NOT_BY_ROOT,
        "a payload signed by any other key does not"
    );
}

#[tokio::test]
async fn with_no_approval_the_root_is_missing_and_audited() {
    let entries = counterparties("agents", ["billing"], None).expect("no approval is no refusal");
    let book = admitted(entries).await;
    let (verdict, actions) = audited(|| {
        let mut named = String::new();
        book.verify(
            &plane(),
            "billing",
            PAYLOAD,
            signed(&key(7), PAYLOAD).as_bytes(),
            &mut named,
        )
    });
    assert_eq!(verdict, SIGNED_MALFORMED_ROOT);
    assert!(
        actions
            .iter()
            .any(|action| action == AUDIT_TRUST_ROOT_MISSING),
        "audited {AUDIT_TRUST_ROOT_MISSING}: {actions:?}"
    );
}

#[test]
fn an_approval_for_an_unconfigured_upstream_refuses_the_generation() {
    let refused = counterparties("agents", ["ledger"], Some(&approvals(&key(7))))
        .expect_err("an approval never stands for a counterparty that is not there");
    assert!(refused.contains("trust.agents.billing"), "{refused}");
}

#[test]
fn every_configured_upstream_is_a_counterparty_and_only_the_approved_one_is_pinned() {
    let entries = counterparties("agents", ["ledger", "billing"], Some(&approvals(&key(7))))
        .expect("the approval reads");
    let names: Vec<&str> = entries.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, ["billing", "ledger"]);
    let pin = |name: &str| {
        entries
            .iter()
            .find(|(n, _)| n == name)
            .and_then(|(_, entry)| entry.pin.clone())
    };
    let billing = pin("billing").expect("billing is pinned");
    assert!(billing.root);
    assert_eq!(billing.key.as_deref(), Some(key_info(&key(7)).as_str()));
    assert!(
        pin("ledger").is_none(),
        "an unapproved upstream pins nothing"
    );
}

#[test]
fn a_malformed_approval_refuses_with_cores_text_verbatim() {
    let bad = written("billing:\n  root:\n    mechanism: jws_issuer_key\n    key: not-a-key\n");
    let refused = trust_entries("agents", &bad).expect_err("not a key");
    let json = busbar_contract::json::to_value(&bad["billing"]).unwrap();
    let expected = busbar_kernel::trust::plane_book::approval_entry("trust.agents.billing", &json)
        .expect_err("the kernel refuses it too");
    assert_eq!(refused, expected);
}

/// A table of configured upstreams, as `unrooted_items` reads them.
struct Table(BTreeMap<&'static str, Arc<UpstreamDef>>);

impl Upstreams for Table {
    fn get(&self, name: &str) -> Option<Arc<UpstreamDef>> {
        self.0.get(name).cloned()
    }
}

fn upstream(pin_spki: Vec<[u8; 32]>, command: Option<ProgramPin>) -> Arc<UpstreamDef> {
    Arc::new(UpstreamDef {
        name: "tools".into(),
        resource: None,
        allow_private: false,
        url: Some("https://tools.example".into()),
        command: command.map(|pin| busbar_kernel::upstreams::StdioCommand {
            argv: vec!["prog".into()],
            env: Vec::new(),
            cwd: None,
            pin,
            idle_s: 0,
        }),
        tls: busbar_kernel::upstreams::UpstreamTls {
            pin_spki,
            client_identity: None,
            trust: None,
        },
        auth: None,
        insecure_transport: None,
    })
}

/// `trust.mcp` as the operator writes it for `tools`: only the item approvals, or those plus the root.
fn item_approvals(with_root: bool) -> BTreeMap<String, TrustEntry> {
    let root = if with_root {
        format!(
            "  root:\n    mechanism: jws_issuer_key\n    key: \"{}\"\n",
            key_info(&key(7))
        )
    } else {
        String::new()
    };
    trust_entries(
        "mcp",
        &written(&format!(
            "tools:\n{root}  items:\n    search: \"sha256:{}\"\n",
            "ab".repeat(32)
        )),
    )
    .expect("the approval reads")
}

#[test]
fn an_unpinned_upstream_cannot_have_its_tools_approved() {
    let table = Table(BTreeMap::from([("tools", upstream(Vec::new(), None))]));
    let refused = unrooted_items("mcp", &table, Some(&item_approvals(false)))
        .expect_err("an item approved on an upstream with no authenticity root is refused");
    assert!(refused.contains("trust.mcp.tools.items"), "{refused}");
    assert!(refused.contains("unpinned"), "{refused}");
    assert!(
        !refused.contains("sha256") && !refused.contains(&"ab".repeat(32)),
        "the refusal names the key, never a digest: {refused}"
    );

    // An upstream that is not configured at all has no root either.
    let none = Table(BTreeMap::new());
    assert!(unrooted_items("mcp", &none, Some(&item_approvals(false))).is_err());

    // A stdio program with no pin is just as unrooted.
    let stdio = Table(BTreeMap::from([(
        "tools",
        upstream(Vec::new(), Some(ProgramPin::Unpinned)),
    )]));
    assert!(unrooted_items("mcp", &stdio, Some(&item_approvals(false))).is_err());
}

#[test]
fn a_rooted_upstream_or_an_approval_with_its_own_root_may_approve_tools() {
    let approvals = item_approvals(false);
    let key_pinned = Table(BTreeMap::from([("tools", upstream(vec![[1; 32]], None))]));
    assert_eq!(unrooted_items("mcp", &key_pinned, Some(&approvals)), Ok(()));

    let program_pinned = Table(BTreeMap::from([(
        "tools",
        upstream(
            Vec::new(),
            Some(ProgramPin::LocalProgram { key: "k".into() }),
        ),
    )]));
    assert_eq!(
        unrooted_items("mcp", &program_pinned, Some(&approvals)),
        Ok(())
    );

    // The approval's own `root` is an authenticity root even on an otherwise unpinned upstream.
    let unpinned = Table(BTreeMap::from([("tools", upstream(Vec::new(), None))]));
    assert_eq!(
        unrooted_items("mcp", &unpinned, Some(&item_approvals(true))),
        Ok(())
    );
    // No approvals at all is never refused.
    assert_eq!(unrooted_items("mcp", &unpinned, None), Ok(()));
}
