// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests for auth `D_JUDGE_CREDENTIAL` config-time resolved credential validation.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use busbar_contract::secret_ref::SecretRef;
use busbar_contract::secure::SecureVec;
use busbar_plugin_sdk::host_side::caller::{BoxFut, InstanceLimits};
use busbar_ports::binder::{
    BindError, ConfigBinder, DestDef, NetworkEndpoint, RefSource, TrustAnchor,
};

use crate::instance::{Ceilings, ImagesBuilder, InstanceSpec, OpenError, OpenPurpose, Registry};
use crate::refusal::RefusalCode;

const REFERENCE: &str = r#"{"env":"JUDGE_KEY"}"#;
const JUDGED: &str = "judged-style";
const PLAIN: &str = "plain-style";
const REFUSAL: &str = "credential: not a service-account key (a JSON object with client_email)";
const GOOD: &str = "good-key";

static JUDGE_CHECKS: AtomicUsize = AtomicUsize::new(0);
static PLAIN_CHECKS: AtomicUsize = AtomicUsize::new(0);
static SEEN: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn credential_of(config: &[u8]) -> String {
    let text = String::from_utf8_lossy(config);
    let Some(at) = text.find("\"credential\":") else {
        return String::new();
    };
    let rest = &text[at + "\"credential\":".len()..];
    match rest.strip_prefix('"') {
        Some(tail) => tail.split('"').next().unwrap_or_default().to_owned(),
        None => rest
            .split('}')
            .next()
            .map(|n| format!("{n}}}"))
            .unwrap_or_default(),
    }
}

const SCHEMA: &str = r#"{"type":"object","properties":{"style":{"type":"string"},"credential":{"x-busbar-secret":true,"writeOnly":true},"settings":{"type":"object"}}}"#;

mod judge {
    use super::*;
    use busbar_plugin_sdk::auth;
    use busbar_plugin_sdk::fail::refused::R_CONFIG;
    use busbar_plugin_sdk::fail::Fail;
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::Auth;

    pub struct Judge;

    impl Open for Judge {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(Judge)
        }
        fn check(_h: &Host, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            JUDGE_CHECKS.fetch_add(1, Ordering::SeqCst);
            let seen = credential_of(config);
            SEEN.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(seen.clone());
            if seen.starts_with('{') || seen == GOOD {
                Ok(())
            } else {
                Err(Fail::refused_because(R_CONFIG, REFUSAL))
            }
        }
        fn describe(d: &mut Describe<'_>) {
            d.methods(auth::M_OUTBOUND)
                .schema(SCHEMA)
                .secret_path("/credential");
            d.item_text(auth::tag::D_OUTBOUND_STYLE, JUDGED);
            d.item_text(auth::tag::D_JUDGE_CREDENTIAL, JUDGED);
        }
    }

    impl Auth for Judge {}

    busbar_plugin_sdk::plugin!(Auth, Judge, name: "judge-credential-auth");
}

mod plain {
    use super::*;
    use busbar_plugin_sdk::auth;
    use busbar_plugin_sdk::fail::Fail;
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::Auth;

    pub struct Plain;

    impl Open for Plain {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(Plain)
        }
        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            PLAIN_CHECKS.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        fn describe(d: &mut Describe<'_>) {
            d.methods(auth::M_OUTBOUND)
                .schema(SCHEMA)
                .secret_path("/credential");
            d.item_text(auth::tag::D_OUTBOUND_STYLE, PLAIN);
        }
    }

    impl Auth for Plain {}

    busbar_plugin_sdk::plugin!(Auth, Plain, name: "plain-credential-auth");
}

struct Custody {
    value: &'static str,
    asked: Mutex<Vec<&'static str>>,
}

impl Custody {
    fn asked(&self) -> Vec<&'static str> {
        self.asked
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl ConfigBinder for Custody {
    fn freeze_network(
        &self,
        _instance: u64,
        endpoints: &[NetworkEndpoint],
    ) -> Result<(), BindError> {
        if endpoints.is_empty() {
            Ok(())
        } else {
            Err(BindError::BadNetwork)
        }
    }
    fn bind(
        &self,
        _instance: u64,
        config: &[u8],
        secret_paths: &[&str],
        trust_paths: &[&str],
        dest_paths: &[&str],
        ref_paths: &[&str],
    ) -> Result<SecureVec, BindError> {
        if let Some(pointer) = trust_paths.iter().chain(dest_paths).next() {
            return Err(BindError::NotAReference {
                pointer: (*pointer).into(),
            });
        }
        let text = String::from_utf8_lossy(config).into_owned();
        let mut asked = self.asked.lock().unwrap_or_else(PoisonError::into_inner);
        if secret_paths.contains(&"/credential") {
            asked.push("secret");
            return Ok(SecureVec::from(
                text.replace(REFERENCE, r#"{"$secret":1}"#).into_bytes(),
            ));
        }
        if ref_paths.contains(&"/credential") {
            asked.push("reference");
        }
        Ok(SecureVec::from(text.into_bytes()))
    }
    fn resolve_refs<'a>(
        &'a self,
        _instance: u64,
        _slot: u32,
        bound: SecureVec,
        _source: &'a dyn RefSource,
    ) -> BoxFut<'a, Result<SecureVec, BindError>> {
        let text = String::from_utf8_lossy(&bound).into_owned();
        let resolved = text.replace(REFERENCE, &format!("\"{}\"", self.value));
        Box::pin(async move { Ok(SecureVec::from(resolved.into_bytes())) })
    }
    fn unbind(&self, _instance: u64) {}
    fn bind_any(
        &self,
        instance: u64,
        config: &[u8],
        secret_paths: &[&str],
        trust_paths: &[&str],
        dest_paths: &[&str],
        ref_paths: &[&str],
    ) -> Result<SecureVec, BindError> {
        self.bind(
            instance,
            config,
            secret_paths,
            trust_paths,
            dest_paths,
            ref_paths,
        )
    }
    fn unbind_refs(&self, _instance: u64, bound: &[u8]) -> Result<SecureVec, BindError> {
        Ok(SecureVec::from(bound))
    }
    fn secret(&self, _instance: u64, _handle: u32) -> Option<SecretRef> {
        None
    }
    fn trust(&self, _instance: u64, _handle: u32) -> Option<Arc<TrustAnchor>> {
        None
    }
    fn dest(&self, _instance: u64, _handle: u32) -> Option<Arc<DestDef>> {
        None
    }
}

fn registry(custody: &Arc<Custody>) -> Registry {
    let process = crate::test_host::shared_process().expect("the process plugin resources");
    let mut images = ImagesBuilder::new(
        &crate::host_fns::HOST,
        Arc::clone(process.slots()),
        Ceilings::DEFAULT,
    );
    for plugin in [&judge::PLUGIN, &plain::PLUGIN] {
        let admitted =
            crate::test_host::admit_linked(plugin).expect("the linked auth image admits");
        images.admit(admitted).expect("the auth image is added");
    }
    Registry::new(
        images.finish(),
        Arc::clone(custody) as Arc<dyn ConfigBinder>,
        Arc::clone(process.ids()),
    )
}

fn bag(style: &str) -> Vec<u8> {
    format!(r#"{{"style":"{style}","credential":{REFERENCE},"settings":{{}}}}"#).into_bytes()
}

fn spec<'a>(identity: &'a str, config: &'a [u8]) -> InstanceSpec<'a> {
    InstanceSpec {
        purpose: OpenPurpose::Canonical,
        store_migration: None,
        identity,
        name: "p-outbound",
        config_json: config,
        limits: InstanceLimits::default(),
        public_url: None,
        caller_upstreams: &[],
        token_exchange_upstreams: &[],
        route_auth: None,
        expected_units: None,
        private_reach: &[],
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("runtime")
}

static SERIAL: Mutex<()> = Mutex::new(());

fn judge(
    value: &'static str,
    identity: &str,
    style: &str,
) -> (Result<bool, OpenError>, Vec<&'static str>) {
    let custody = Arc::new(Custody {
        value,
        asked: Mutex::new(Vec::new()),
    });
    let registry = registry(&custody);
    let config = bag(style);
    let refs: Arc<dyn RefSource> = Arc::new(crate::chains::DeniedRefs);
    let judged =
        runtime().block_on(registry.judge_credential(&spec(identity, &config), style, &refs));
    (judged, custody.asked())
}

#[test]
fn a_stating_image_judges_the_resolved_credential_and_its_refusal_text_comes_back() {
    let _serial = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
    SEEN.lock().unwrap_or_else(PoisonError::into_inner).clear();
    let (judged, asked) = judge("not-a-key", "judge-credential-auth", JUDGED);
    assert_eq!(
        asked,
        ["reference"],
        "the credential position is resolved, never bound as a handle"
    );
    assert_eq!(
        SEEN.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_slice(),
        ["not-a-key"],
        "the image's check saw the RESOLVED credential"
    );
    match judged {
        Err(OpenError::Config { text, .. }) => assert_eq!(text, REFUSAL, "the image's own words"),
        other => panic!("the image's refusal, not {other:?}"),
    }

    SEEN.lock().unwrap_or_else(PoisonError::into_inner).clear();
    let (judged, _) = judge(GOOD, "judge-credential-auth", JUDGED);
    assert!(
        matches!(judged, Ok(true)),
        "an accepted credential is judged and passes: {judged:?}"
    );
    assert_eq!(
        SEEN.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_slice(),
        [GOOD]
    );
}

#[test]
fn fix1_a_module_named_by_a_former_name_still_judges_its_credential() {
    /// The judging image under a new name, still answering to its former one.
    mod renamed {
        use busbar_plugin_sdk::auth;
        use busbar_plugin_sdk::fail::refused::R_CONFIG;
        use busbar_plugin_sdk::fail::Fail;
        use busbar_plugin_sdk::host::Host;
        use busbar_plugin_sdk::need::ChainBytes;
        use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
        use busbar_plugin_sdk::Auth;

        pub struct Renamed;

        impl Open for Renamed {
            async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
                Ok(Renamed)
            }
            fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
                Err(Fail::refused_because(R_CONFIG, super::REFUSAL))
            }
            fn describe(d: &mut Describe<'_>) {
                d.methods(auth::M_OUTBOUND)
                    .schema(super::SCHEMA)
                    .secret_path("/credential");
                d.item_text(auth::tag::D_OUTBOUND_STYLE, super::JUDGED);
                d.item_text(auth::tag::D_JUDGE_CREDENTIAL, super::JUDGED);
            }
        }

        impl Auth for Renamed {}

        busbar_plugin_sdk::plugin!(Auth, Renamed, former_names: "old-judge-auth", name: "renamed-judge-auth");
    }

    let custody = Arc::new(Custody {
        value: "not-a-key",
        asked: Mutex::new(Vec::new()),
    });
    let process = crate::test_host::shared_process().expect("the process plugin resources");
    let mut images = ImagesBuilder::new(
        &crate::host_fns::HOST,
        Arc::clone(process.slots()),
        Ceilings::DEFAULT,
    );
    let admitted = crate::test_host::admit_linked(&renamed::PLUGIN).expect("the image admits");
    images.admit(admitted).expect("the auth image is added");
    let registry = Registry::new(
        images.finish(),
        Arc::clone(&custody) as Arc<dyn ConfigBinder>,
        Arc::clone(process.ids()),
    );
    let config = bag(JUDGED);
    let refs: Arc<dyn RefSource> = Arc::new(crate::chains::DeniedRefs);
    for identity in ["renamed-judge-auth", "old-judge-auth"] {
        let judged =
            runtime().block_on(registry.judge_credential(&spec(identity, &config), JUDGED, &refs));
        assert!(
            matches!(judged, Err(OpenError::Config { .. })),
            "the credential is refused under `{identity}`: {judged:?}"
        );
    }
}

#[test]
fn an_image_that_states_no_judgement_is_never_called() {
    let _serial = SERIAL.lock().unwrap_or_else(PoisonError::into_inner);
    let before = PLAIN_CHECKS.load(Ordering::SeqCst);
    let (judged, asked) = judge("not-a-key", "plain-credential-auth", PLAIN);
    assert!(
        matches!(judged, Ok(false)),
        "not stated = not judged: {judged:?}"
    );
    assert!(asked.is_empty(), "nothing was bound or resolved");
    assert_eq!(
        PLAIN_CHECKS.load(Ordering::SeqCst),
        before,
        "the image was not called"
    );

    let before = JUDGE_CHECKS.load(Ordering::SeqCst);
    let (judged, _) = judge("not-a-key", "judge-credential-auth", PLAIN);
    assert!(
        matches!(judged, Ok(false)),
        "a style the image does not state: {judged:?}"
    );
    assert_eq!(JUDGE_CHECKS.load(Ordering::SeqCst), before);
}

#[test]
fn a_judgement_item_names_a_declared_style_once() {
    use busbar_plugin_sdk::auth::tag as at;
    use busbar_plugin_sdk::records::{tag, MaskRec, Records, Reply, Writer};
    let describe = |styles: &[&str], judged: &[&str]| {
        let mut out = Reply::new();
        out.put_pod(
            tag::D_METHODS,
            &MaskRec {
                mask: busbar_plugin_sdk::auth::REQUIRED,
            },
        )
        .unwrap();
        for style in styles {
            out.put_text(at::D_OUTBOUND_STYLE, style).unwrap();
        }
        for style in judged {
            out.put_text(at::D_JUDGE_CREDENTIAL, style).unwrap();
        }
        out
    };
    let ok = describe(&["jwt-bearer", "bearer"], &["jwt-bearer"]);
    crate::chains::decode_described(
        busbar_plugin_sdk::types::KindCode::Auth,
        Records::new(ok.as_bytes()),
    )
    .expect("a judgement for a declared style admits");
    for bad in [
        describe(&["bearer"], &["jwt-bearer"]),
        describe(&["jwt-bearer"], &["jwt-bearer", "jwt-bearer"]),
    ] {
        let e = crate::chains::decode_described(
            busbar_plugin_sdk::types::KindCode::Auth,
            Records::new(bad.as_bytes()),
        )
        .err()
        .expect("refused");
        assert_eq!(
            (e.code, e.field),
            (RefusalCode::DescribeInvalid, "describe.judge_credential")
        );
    }
}
