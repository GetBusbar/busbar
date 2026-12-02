// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PLUG-A2A-OPEN-4K: a config-only CHECK whose answer passes the first 4 KiB block grows it like any other answer.
//! Every open runs the CHECK first under the config-only CHECK host, so a CHECK that cannot grow its answer makes
//! the open fail too. Observed on busbar-plane-a2a: an A2A bag of 96 agents (4,553 bytes), written back as CONFIG
//! by `check_settled`, failed the open with `Fault(Panic)` and no message, though nothing panicked. Growing the
//! answer block is the host's own buffer within max_out, not a host service. An answer that does not fit max_out
//! is the plugin's size-limit refusal, never a FAULT.
//!
//! The image is a real linked auth image admitted through the loader's own `admit_linked`, and the registry is
//! the production one.

use std::sync::Arc;

use busbar_contract::secret_ref::SecretRef;
use busbar_contract::secure::SecureVec;
use busbar_plugin_sdk::fail::CallError;
use busbar_plugin_sdk::host_side::caller::{BoxFut, InstanceLimits};
use busbar_ports::binder::{
    BindError, ConfigBinder, DestDef, NetworkEndpoint, RefSource, TrustAnchor,
};

use crate::instance::{Ceilings, ImagesBuilder, InstanceSpec, OpenError, OpenPurpose, Registry};

/// The image's declared max_out: larger than the first 4 KiB block, smaller than an `over` answer.
const MAX_OUT: u64 = 32 << 10;

const SCHEMA: &str =
    r#"{"type":"object","properties":{"pad":{"type":"string"},"over":{"type":"boolean"}}}"#;

mod settles {
    use super::*;
    use busbar_plugin_sdk::auth;
    use busbar_plugin_sdk::fail::Fail;
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::records::{settled, FormatsRec, Full, Out, FMT_CHECK_SETTLES};
    use busbar_plugin_sdk::Auth;

    pub struct Settles;

    impl Open for Settles {
        async fn open(_h: &'static Host, _config: ChainBytes) -> Result<Self, Fail> {
            Ok(Settles)
        }
        fn check(_h: &Host, _config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            Ok(())
        }
        /// The bag back as CONFIG, always (as busbar-plane-a2a's `check_settled` does); a bag holding `"over"`
        /// settles to an answer larger than the image's max_out.
        fn check_settled(_h: &Host, config: &[u8], w: &mut Out<'_>) -> Result<(), Full> {
            if config.windows(6).any(|at| at == b"\"over\"") {
                let big = vec![b' '; usize::try_from(MAX_OUT).unwrap_or(usize::MAX) * 2];
                return settled::config(w, &big);
            }
            settled::config(w, config)
        }
        fn describe(d: &mut Describe<'_>) {
            d.methods(auth::M_OUTBOUND).schema(SCHEMA).max_out(MAX_OUT);
            d.item_text(auth::tag::D_OUTBOUND_STYLE, "check-grow-style");
            d.formats(FormatsRec {
                settings: 1,
                settings_oldest: 0,
                data: 0,
                data_oldest: 0,
                flags: FMT_CHECK_SETTLES,
                _r: 0,
            });
        }
    }

    impl Auth for Settles {}

    busbar_plugin_sdk::plugin!(Auth, Settles, name: "check-grow-auth");
}

/// Binds the bag as it is: no secret, trust, destination or reference position. The CHECK declares no network
/// endpoint, so the frozen network candidate is the empty set (as the kernel binder freezes it); any endpoint is
/// refused (fail closed). Without this the trait default refuses every freeze, and a CHECK that grew and passed
/// still failed the open as "CHECK network authority is missing".
struct Binder;

impl ConfigBinder for Binder {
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
        _: u64,
        config: &[u8],
        _: &[&str],
        _: &[&str],
        _: &[&str],
        _: &[&str],
    ) -> Result<Vec<u8>, BindError> {
        Ok(config.to_vec())
    }
    fn bind_any(
        &self,
        id: u64,
        config: &[u8],
        secret: &[&str],
        trust: &[&str],
        dest: &[&str],
        refs: &[&str],
    ) -> Result<Vec<u8>, BindError> {
        self.bind(id, config, secret, trust, dest, refs)
    }
    fn resolve_refs<'a>(
        &'a self,
        _: u64,
        _: u32,
        bound: Vec<u8>,
        _: &'a dyn RefSource,
    ) -> BoxFut<'a, Result<SecureVec, BindError>> {
        Box::pin(async move { Ok(SecureVec::from(bound)) })
    }
    fn unbind(&self, _: u64) {}
    fn unbind_refs(&self, _: u64, bound: &[u8]) -> Result<SecureVec, BindError> {
        Ok(SecureVec::from(bound))
    }
    fn secret(&self, _: u64, _: u32) -> Option<SecretRef> {
        None
    }
    fn trust(&self, _: u64, _: u32) -> Option<Arc<TrustAnchor>> {
        None
    }
    fn dest(&self, _: u64, _: u32) -> Option<Arc<DestDef>> {
        None
    }
}

fn registry() -> Registry {
    let process = crate::test_host::shared_process().expect("the process plugin resources");
    let mut images = ImagesBuilder::new(
        &crate::host_fns::HOST,
        Arc::clone(process.slots()),
        Ceilings::DEFAULT,
    );
    let admitted =
        crate::test_host::admit_linked(&settles::PLUGIN).expect("the linked auth image admits");
    images.admit(admitted).expect("the auth image is added");
    Registry::new(
        images.finish(),
        Arc::new(Binder) as Arc<dyn ConfigBinder>,
        Arc::clone(process.ids()),
    )
}

fn spec(config: &[u8]) -> InstanceSpec<'_> {
    InstanceSpec {
        purpose: OpenPurpose::Canonical,
        store_migration: None,
        identity: "check-grow-auth",
        name: "p-check-grow",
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

fn check(config: &[u8]) -> Result<(), OpenError> {
    let registry = registry();
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("runtime")
        .block_on(registry.check(&spec(config)))
}

/// A bag of `bytes` bytes (the padding string makes up the rest).
fn bag(bytes: usize) -> Vec<u8> {
    let frame = br#"{"pad":""}"#.len();
    format!(r#"{{"pad":"{}"}}"#, "a".repeat(bytes - frame)).into_bytes()
}

#[test]
fn a_check_whose_settled_answer_passes_4_kib_grows_and_passes() {
    // 3,000 bytes fits the first block; 4,553 (the 96-agent A2A bag) and 12,120 (257 agents) pass it.
    for bytes in [3_000, 4_553, 12_120] {
        let got = check(&bag(bytes));
        assert!(
            got.is_ok(),
            "a {bytes}-byte bag settled whole under max_out must pass the CHECK, got {got:?}"
        );
    }
}

#[test]
fn a_check_whose_settled_answer_passes_max_out_is_a_size_refusal_never_a_fault() {
    let got = check(br#"{"pad":"","over":true}"#);
    match got {
        Ok(()) => panic!("an answer past max_out cannot pass the CHECK"),
        Err(OpenError::Call(CallError::Fault(reason))) => {
            panic!("an answer past max_out is a size-limit refusal, not FAULT {reason:?}")
        }
        Err(e) => assert!(
            format!("{e:?}").contains("do not fit"),
            "the SDK's size-limit refusal of the check, got {e:?}"
        ),
    }
}
