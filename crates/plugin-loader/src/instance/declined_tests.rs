// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! OWNER (rc.2, the one generic load step): "settings > validate > load or fail". Core hands the plugin its opaque
//! settings; the plugin validates them however it likes (an access key among them: core knows nothing of what
//! any of them means) and answers OK (loaded) or a FAIL with its code and its own reason. Core then does not load the
//! instance, keeps the plugin's code and reason (scrubbed and cut as every plugin text), and reports the decline
//! once to the installed decline sink, which the root logs and audits as `plugin declined to load: <reason>`.
//! The same for every kind; here an auth image, refused at `check` (validate) and at `open` (load).

use std::sync::{Arc, Mutex, PoisonError};

use busbar_plugin_sdk::fail::refused::{R_CONFIG, R_DENIED};
use busbar_plugin_sdk::host_side::caller::InstanceLimits;
use busbar_ports::binder::{ConfigBinder, RefSource};

use crate::instance::{
    declined_message, set_decline_sink, Ceilings, ImagesBuilder, InstanceSpec, OpenError,
    OpenPurpose, Registry,
};

mod declining {
    use busbar_plugin_sdk::fail::refused::{R_CONFIG, R_DENIED};
    use busbar_plugin_sdk::fail::Fail;
    use busbar_plugin_sdk::host::Host;
    use busbar_plugin_sdk::need::ChainBytes;
    use busbar_plugin_sdk::plugin::{Describe, Endpoints, Open};
    use busbar_plugin_sdk::Auth;

    fn says(config: &[u8], word: &str) -> bool {
        config.windows(word.len()).any(|w| w == word.as_bytes())
    }

    pub struct Declining;

    impl Open for Declining {
        async fn open(_h: &'static Host, config: ChainBytes) -> Result<Self, Fail> {
            if config.with(|bytes| says(bytes, "expired")) {
                return Err(Fail::refused_because(
                    R_DENIED,
                    "access_key expired before load",
                ));
            }
            Ok(Declining)
        }
        fn check(_h: &Host, config: &[u8], _ends: &mut Endpoints<'_>) -> Result<(), Fail> {
            if says(config, "forged") {
                return Err(Fail::refused_because(R_CONFIG, "access_key is not valid"));
            }
            Ok(())
        }
        fn describe(d: &mut Describe<'_>) {
            d.schema(r#"{"type":"object"}"#);
        }
    }

    impl Auth for Declining {}

    busbar_plugin_sdk::plugin!(Auth, Declining, name: "declining-auth");
}

/// Every decline the test sink received: (kind word, configured name, code, reason).
type Decline = (&'static str, String, u32, String);
static DECLINES: Mutex<Vec<Decline>> = Mutex::new(Vec::new());

fn test_sink(kind: &'static str, instance: &str, code: u32, reason: &str) {
    DECLINES
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push((kind, instance.to_owned(), code, reason.to_owned()));
}

fn declines_for(instance: &str) -> Vec<(&'static str, u32, String)> {
    DECLINES
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .iter()
        .filter(|(_, name, _, _)| name == instance)
        .map(|(kind, _, code, reason)| (*kind, *code, reason.clone()))
        .collect()
}

fn registry() -> Registry {
    let process = crate::test_host::shared_process().expect("the process plugin resources");
    let mut images = ImagesBuilder::new(
        &crate::host_fns::HOST,
        Arc::clone(process.slots()),
        Ceilings::DEFAULT,
    );
    let admitted =
        crate::test_host::admit_linked(&declining::PLUGIN).expect("the linked auth image admits");
    images.admit(admitted).expect("the auth image is added");
    Registry::new(
        images.finish(),
        Arc::new(crate::test_host::PlainBinder) as Arc<dyn ConfigBinder>,
        Arc::clone(process.ids()),
    )
}

fn open(name: &str, config: &str) -> Result<(), OpenError> {
    set_decline_sink(test_sink);
    let registry = registry();
    let needs = Arc::new(crate::chains::DeniedNeeds);
    let refs: Arc<dyn RefSource> = Arc::new(crate::chains::DeniedRefs);
    let spec = InstanceSpec {
        purpose: OpenPurpose::Canonical,
        store_migration: None,
        identity: "declining-auth",
        name,
        config_json: config.as_bytes(),
        limits: InstanceLimits::default(),
        public_url: None,
        caller_upstreams: &[],
        token_exchange_upstreams: &[],
        route_auth: None,
        expected_units: None,
        private_reach: &[],
    };
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .expect("runtime")
        .block_on(async {
            let prepared = registry.reserve(&spec)?;
            registry
                .open_auth_reserved(prepared, &needs, &refs)
                .await
                .map(drop)
        })
}

#[test]
fn a_plugin_that_refuses_its_settings_at_validate_is_not_loaded_and_its_reason_is_reported() {
    let refused = open("auth.declined-check", r#"{"access_key":"forged"}"#);
    let Err(OpenError::Config { code, text, .. }) = refused else {
        panic!("not loaded, with the plugin's own refusal: {refused:?}");
    };
    assert_eq!(
        (code, text.as_str()),
        (R_CONFIG, "access_key is not valid"),
        "the plugin's code and its own reason, not core's words"
    );
    assert_eq!(
        declines_for("auth.declined-check"),
        [("auth", R_CONFIG, "access_key is not valid".to_owned())],
        "reported once, to be logged and audited"
    );
}

#[test]
fn a_plugin_that_refuses_at_load_is_not_loaded_and_its_reason_is_reported() {
    let refused = open("auth.declined-open", r#"{"access_key":"expired"}"#);
    let Err(OpenError::Config { code, text, .. }) = refused else {
        panic!("not loaded, with the plugin's own refusal: {refused:?}");
    };
    assert_eq!(
        (code, text.as_str()),
        (R_DENIED, "access_key expired before load")
    );
    assert_eq!(
        declines_for("auth.declined-open"),
        [(
            "auth",
            R_DENIED,
            "access_key expired before load".to_owned()
        )]
    );
}

#[test]
fn a_plugin_that_accepts_its_settings_loads_and_nothing_is_reported() {
    assert!(open("auth.accepted", r#"{"access_key":"good"}"#).is_ok());
    assert!(declines_for("auth.accepted").is_empty());
}

#[test]
fn the_decline_reads_plugin_declined_to_load_and_the_plugins_reason() {
    assert_eq!(
        declined_message("access_key is not valid"),
        "plugin declined to load: access_key is not valid"
    );
}
