// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! B-BND-G07B (S11 one-arrival, charter rule 8): which secret references config time resolves is decided by
//! the fact the loader admitted for the image (D_RESOLVES_OFFLINE, accepted only from a signer allowed to
//! state it), never by how the image arrived. An image carrying the admitted fact is resolved at config time
//! whatever its arrival; an image without it is not, compiled in or dropped in. The axis is process-global,
//! so this test owns its own binary and publishes one there.

use std::sync::Arc;

use busbar_contract::json;
use busbar_contract::plugin_settings::Settings;
use busbar_contract::redacted::Secret;
use busbar_contract::secret::{SecretAxis, SecretBytes, SecretCalls, SecretRefused};
use busbar_contract::secret_ref::{SecretRef, Sugars};
use busbar_kernel::config::secret::SecretResolver;

/// Dropped in, carrying the admitted offline fact.
const DROPPED_OFFLINE: &str = "test-dropped-offline";
/// Compiled in, carrying the admitted offline fact.
const COMPILED_OFFLINE: &str = "test-compiled-offline";
/// Dropped in, no admitted offline fact (nothing verified it may resolve at config time).
const DROPPED_UNVERIFIED: &str = "test-dropped-unverified";
/// Compiled in, no admitted offline fact.
const COMPILED_UNVERIFIED: &str = "test-compiled-unverified";

/// The fixed refusal every probe instance answers, so a config-time resolution is visible as one line.
const PROBED: &str = "probe instance was asked to resolve";

struct Probe;
impl SecretCalls for Probe {
    fn resolve(&self, _settings: &[u8]) -> Result<Secret<Vec<u8>>, SecretRefused> {
        Err(SecretRefused {
            error_kind: busbar_contract::secret::codes::ERROR_KIND_INVALID,
            text: PROBED.to_owned(),
        })
    }
}

struct ArrivalAxis;
impl SecretAxis for ArrivalAxis {
    fn sugars(&self) -> Sugars {
        Sugars::default()
    }
    fn answers(&self, module: &str) -> bool {
        [
            DROPPED_OFFLINE,
            COMPILED_OFFLINE,
            DROPPED_UNVERIFIED,
            COMPILED_UNVERIFIED,
        ]
        .contains(&module)
    }
    fn linked(&self, module: &str) -> bool {
        module == COMPILED_OFFLINE || module == COMPILED_UNVERIFIED
    }
    fn resolves_offline(&self, module: &str) -> bool {
        module == COMPILED_OFFLINE || module == DROPPED_OFFLINE
    }
    fn shared(&self, _module: &str) -> Result<Arc<dyn SecretCalls>, String> {
        Ok(Arc::new(Probe))
    }
    fn open(
        &self,
        _module: &str,
        _settings: Option<&Settings>,
        _resolve: &dyn Fn(&SecretRef) -> Result<SecretBytes, String>,
    ) -> Result<Arc<dyn SecretCalls>, String> {
        Ok(Arc::new(Probe))
    }
}

static ARRIVAL_AXIS: ArrivalAxis = ArrivalAxis;

fn publish() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        busbar_kernel::preflight::publish_root_rows(busbar_kernel::preflight::RootInstall {
            secret_axis: Some(&ARRIVAL_AXIS),
            ..Default::default()
        });
    });
}

/// The lines config time reports for one reference to `module` (`--validate`'s and boot's registration walk).
fn judged(module: &str) -> Vec<String> {
    publish();
    let reference: SecretRef =
        json::from_value(&json::json!({"module": module, "settings": {"name": "x"}}))
            .expect("a canonical source reference");
    busbar_kernel::config_validate::unresolved_refs(
        [("registrations.probe.credential".to_owned(), &reference)],
        &ARRIVAL_AXIS,
        &SecretResolver::builtins_only(),
    )
}

#[test]
fn a_dropped_in_image_with_the_admitted_offline_fact_is_resolved_as_a_compiled_in_one() {
    let compiled = judged(COMPILED_OFFLINE);
    assert_eq!(
        compiled.len(),
        1,
        "a compiled-in image with the fact is resolved at config time: {compiled:?}"
    );
    assert!(compiled[0].contains(PROBED), "{compiled:?}");
    let dropped = judged(DROPPED_OFFLINE);
    assert_eq!(
        dropped, compiled,
        "the same admitted fact earns the same config-time resolution, whatever the arrival"
    );
}

#[test]
fn an_image_without_the_admitted_offline_fact_is_not_resolved_at_config_time() {
    let dropped = judged(DROPPED_UNVERIFIED);
    assert!(
        dropped.is_empty(),
        "a dropped-in image with no admitted fact is not resolved: {dropped:?}"
    );
    let compiled = judged(COMPILED_UNVERIFIED);
    assert!(
        compiled.is_empty(),
        "being compiled in grants nothing the loader did not admit: {compiled:?}"
    );
}
