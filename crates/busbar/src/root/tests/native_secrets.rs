// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! WP3 step 2: the kernel's secret seam over native secret images. A reference to an admitted native secret
//! image resolves through custody to that image's open instance, which sees the reference's settings only (I2);
//! its settings are judged against the image's reference schema; a module no native image answers is refused.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use busbar_contract::secret::SecretAxis;
use busbar_contract::secure::SecureVec;
use busbar_kernel::config::grammar::SecretSource as ImageSource;
use busbar_kernel::custody::SecretSource;
use busbar_kernel::plugin_config::{Binder, ConfigBinder};
use busbar_ports::secret::{SecretAnswer, SecretPort};
use busbar_ports::{CallCx, PortError};

use super::{NativeSecrets, Opened};
use crate::root::secret_custody::BootSecrets;

struct Port {
    seen: Mutex<Vec<Vec<u8>>>,
}

impl SecretPort for Port {
    fn resolve<'a>(
        &'a self,
        _cx: CallCx,
        reference: &'a [u8],
    ) -> core::pin::Pin<
        Box<dyn core::future::Future<Output = Result<SecretAnswer, PortError>> + Send + 'a>,
    > {
        self.seen.lock().expect("seen").push(reference.to_vec());
        Box::pin(core::future::ready(Ok(SecretAnswer {
            value: SecureVec::from(b"vault-material-0003".as_slice()),
            lease_s: None,
        })))
    }
}

const SCHEMA: &str =
    r#"{"type":"object","required":["path"],"properties":{"path":{"type":"string"}}}"#;

/// An axis whose one admitted native image, `secret-vault`, answers to `vault`, with `vault` open as instance 21.
fn axis(runtime: &tokio::runtime::Runtime) -> (NativeSecrets, Arc<Port>) {
    let port = Arc::new(Port {
        seen: Mutex::new(Vec::new()),
    });
    (
        axis_over(runtime, Arc::clone(&port) as Arc<dyn SecretPort>),
        port,
    )
}

/// The same axis over any port.
fn axis_over(runtime: &tokio::runtime::Runtime, port: Arc<dyn SecretPort>) -> NativeSecrets {
    let axis = NativeSecrets {
        admitted: arc_swap::ArcSwapOption::const_empty(),
        opened: arc_swap::ArcSwapOption::const_empty(),
    };
    let grammar = busbar_kernel::config::Grammar::empty().with_secret_sources(BTreeMap::from([(
        "vault".to_owned(),
        ImageSource {
            identity: "secret-vault".to_owned(),
            ref_schema: SCHEMA.to_owned(),
        },
    )]));
    axis.publish_images(
        &grammar,
        ["secret-vault"].into_iter(),
        ["secret-vault"].into_iter(),
        std::iter::empty(),
    );
    let binder: Arc<dyn ConfigBinder> =
        Arc::new(Binder::new(Arc::new(Default::default()), Vec::new()));
    let prefix = BootSecrets::empty(
        binder,
        Arc::new(busbar_plugin_loader::instance::SlotTable::new()),
    )
    .with_opened("vault", SecretSource { instance: 21, port })
    .expect("the vault instance opens into the prefix");
    axis.opened.store(Some(Arc::new(Opened {
        prefix,
        runtime: runtime.handle().clone(),
    })));
    axis
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .expect("a runtime")
}

#[test]
fn a_reference_resolves_through_the_native_image_with_its_settings_only() {
    let runtime = runtime();
    let (axis, port) = axis(&runtime);
    assert!(axis.answers("vault"));
    assert!(axis.linked("vault"), "a linked image's names are linked");
    let value = axis
        .shared("vault")
        .expect("the native image answers")
        .resolve(br#"{"path":"kv/db"}"#)
        .expect("the instance resolves");
    let seal = busbar_kernel::seal::lend();
    assert_eq!(value.expose(&seal).as_slice(), b"vault-material-0003");
    let seen = port.seen.lock().expect("seen").clone();
    assert_eq!(seen.len(), 1, "one resolve reaches the port");
    let seen = String::from_utf8(seen[0].clone()).expect("utf-8");
    assert!(seen.contains("kv/db"), "{seen}");
    assert!(
        !seen.contains("module") && !seen.contains("vault\""),
        "the port sees its settings only: {seen}"
    );
}

#[test]
fn settings_are_judged_against_the_reference_schema() {
    let runtime = runtime();
    let (axis, _) = axis(&runtime);
    let good: busbar_contract::plugin_settings::Settings =
        busbar_contract::json::parse(br#"{"path":"kv/db"}"#).expect("settings");
    let bad: busbar_contract::plugin_settings::Settings =
        busbar_contract::json::parse(br#"{"key":"x"}"#).expect("settings");
    assert!(axis.check("vault", &good).is_ok());
    assert!(axis.check("vault", &bad).is_err());
}

#[test]
fn a_module_no_native_image_answers_is_refused() {
    let runtime = runtime();
    let (axis, _) = axis(&runtime);
    assert!(!axis.answers("door-vault"));
    assert!(axis.shared("door-vault").is_err());
}

/// R18: an admitted image that declares module-level settings (its D_SCHEMA) answers so by every name
/// it is admitted under, whatever its arrival; a module no such image answers declares none (fail closed).
#[test]
fn module_settings_are_declared_by_the_admitted_images_own_schema() {
    let runtime = runtime();
    let (axis, _) = axis(&runtime);
    assert!(axis.declares_module_settings("vault"));
    assert!(!axis.declares_module_settings("door-vault"));

    let undeclared = NativeSecrets {
        admitted: arc_swap::ArcSwapOption::const_empty(),
        opened: arc_swap::ArcSwapOption::const_empty(),
    };
    let grammar = busbar_kernel::config::Grammar::empty().with_secret_sources(BTreeMap::from([(
        "vault".to_owned(),
        ImageSource {
            identity: "secret-vault".to_owned(),
            ref_schema: SCHEMA.to_owned(),
        },
    )]));
    undeclared.publish_images(
        &grammar,
        std::iter::empty(),
        std::iter::empty(),
        std::iter::empty(),
    );
    assert!(!undeclared.declares_module_settings("vault"));
}

/// W2 secret-offline: the axis answers `resolves_offline` from the image's declared fact AND compiled-in, never
/// from arrival alone.
#[test]
fn resolves_offline_is_the_declared_fact_of_a_compiled_in_image() {
    let build = |linked: &[&'static str], offline: &[&'static str]| {
        let axis = NativeSecrets {
            admitted: arc_swap::ArcSwapOption::const_empty(),
            opened: arc_swap::ArcSwapOption::const_empty(),
        };
        let grammar =
            busbar_kernel::config::Grammar::empty().with_secret_sources(BTreeMap::from([(
                "vault".to_owned(),
                ImageSource {
                    identity: "secret-vault".to_owned(),
                    ref_schema: SCHEMA.to_owned(),
                },
            )]));
        axis.publish_images(
            &grammar,
            linked.iter().copied(),
            std::iter::empty(),
            offline.iter().copied(),
        );
        axis
    };
    let stated = build(&["secret-vault"], &["secret-vault"]);
    assert!(stated.resolves_offline("vault"));
    let linked_only = build(&["secret-vault"], &[]);
    assert!(linked_only.linked("vault") && !linked_only.resolves_offline("vault"));
    let dropped = build(&[], &["secret-vault"]);
    assert!(!dropped.resolves_offline("vault"));
    assert!(!stated.resolves_offline("unknown"));
}

/// A port whose refusal text echoes the value (SA-14).
struct Echoing;

impl SecretPort for Echoing {
    fn resolve<'a>(
        &'a self,
        _cx: CallCx,
        _reference: &'a [u8],
    ) -> core::pin::Pin<
        Box<dyn core::future::Future<Output = Result<SecretAnswer, PortError>> + Send + 'a>,
    > {
        Box::pin(core::future::ready(Err(PortError::Refused {
            code: busbar_plugin_sdk::fail::refused::R_DENIED,
            text: Box::from("backend rejected hunter2-the-secret-value"),
            error: None,
        })))
    }
}

#[test]
fn a_refusal_text_that_echoes_the_value_never_reaches_the_native_axis_error() {
    let runtime = runtime();
    let axis = axis_over(&runtime, Arc::new(Echoing));
    let refused = axis
        .shared("vault")
        .expect("the native image answers")
        .resolve(br#"{"path":"kv/db"}"#)
        .expect_err("the source refuses");
    assert!(
        !refused.text.contains("hunter2-the-secret-value"),
        "{}",
        refused.text
    );
    assert_eq!(
        refused.error_kind,
        busbar_contract::secret::codes::ERROR_KIND_DENIED
    );
    assert!(refused.text.contains("cannot resolve"), "{}", refused.text);
}

struct Absent;

impl SecretPort for Absent {
    fn resolve<'a>(
        &'a self,
        _cx: CallCx,
        _reference: &'a [u8],
    ) -> core::pin::Pin<
        Box<dyn core::future::Future<Output = Result<SecretAnswer, PortError>> + Send + 'a>,
    > {
        Box::pin(core::future::ready(Err(PortError::Refused {
            code: busbar_plugin_sdk::fail::refused::R_NOT_FOUND,
            text: Box::from("environment variable 'hunter2-the-secret-name' is unset"),
            error: None,
        })))
    }
}

/// CHANGELOG 1.6.0 (a secret source's own refusal text): a source that cannot find the secret is
/// stated by core's fixed text for the kind, never by the source's own words.
#[test]
fn a_not_found_refusal_is_stated_by_the_fixed_text_for_its_kind() {
    let runtime = runtime();
    let axis = axis_over(&runtime, Arc::new(Absent));
    let refused = axis
        .shared("vault")
        .expect("the native image answers")
        .resolve(br#"{"path":"kv/db"}"#)
        .expect_err("the source refuses");
    assert_eq!(
        refused.error_kind,
        busbar_contract::secret::codes::ERROR_KIND_NOT_FOUND
    );
    assert!(
        refused
            .text
            .ends_with("cannot resolve: not found (the source cannot resolve it)"),
        "{}",
        refused.text
    );
    assert!(
        !refused.text.contains("hunter2-the-secret-name") && !refused.text.contains("is unset"),
        "the source's own text never reaches the error: {}",
        refused.text
    );
}
