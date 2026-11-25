// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_contract::redacted::Secret;

#[test]
fn resolver_retains_raw_bytes_and_trims_the_text_view() {
    let reference = fixed_reference("raw-text-source");
    let r = fixed_value("raw-text-source", b"abc\n");
    assert_eq!(
        r.resolve(&reference).unwrap(),
        Secret::new(b"abc\n".to_vec())
    );
    assert_eq!(
        r.resolve_string(&reference).unwrap(),
        Secret::new("abc".to_string())
    );
}

#[test]
fn resolver_unknown_module_without_plugin_fails_closed() {
    let r = SecretResolver::builtins_only();
    let err = r.resolve(&fixed_reference("unknown-source")).unwrap_err();
    assert!(
        err.contains("unknown-source") && err.contains("fail-closed"),
        "unknown module with no plugin refuses: {err}"
    );
}

#[test]
fn resolver_delegates_to_plugin_and_fails_closed_on_empty_or_error() {
    let r = fixed_resolver(vec![
        (
            fixed_reference("source-ok"),
            Ok(Secret::new(b"plugin-secret".to_vec())),
        ),
        (fixed_reference("source-empty"), Ok(Secret::new(Vec::new()))),
        (
            fixed_reference("second-source"),
            Ok(Secret::new(b"second-value".to_vec())),
        ),
    ]);
    assert_eq!(
        r.resolve(&fixed_reference("source-ok")).unwrap(),
        Secret::new(b"plugin-secret".to_vec())
    );
    assert!(r
        .resolve(&fixed_reference("source-empty"))
        .unwrap_err()
        .contains("EMPTY"));
    assert!(r
        .resolve(&fixed_reference("source-missing"))
        .unwrap_err()
        .contains("failed to resolve"));
    assert_eq!(
        r.resolve_string(&fixed_reference("second-source")).unwrap(),
        Secret::new("second-value".to_string())
    );
}

/// SA-14: a secret plugin's free refusal text never reaches the boot/apply error, whatever it says.
#[test]
fn a_plugin_refusal_text_that_echoes_the_value_never_reaches_the_error() {
    use busbar_contract::secret::codes::ERROR_KIND_DENIED;
    use busbar_contract::secret::SecretResolve as _;
    const VALUE: &str = "hunter2-the-secret-value";
    let reference = fixed_reference("echoing-source");
    let r = fixed_resolver(vec![(
        reference.clone(),
        Err(SecretRefused {
            error_kind: ERROR_KIND_DENIED,
            text: format!("backend rejected the value {VALUE}"),
        }),
    )]);
    let scope = busbar_contract::config_time::ConfigScope::config_time();

    let plain = r.resolve(&reference).unwrap_err();
    assert!(!plain.contains(VALUE), "{plain}");
    let scoped = r.resolve_at_config(&reference, &scope).unwrap_err();
    assert!(!scoped.contains(VALUE), "{scoped}");
    let text = r.resolve_string_at_config(&reference, &scope).unwrap_err();
    assert!(!text.contains(VALUE), "{text}");
    let refused = r.resolve_refusing(&reference, None).unwrap_err();
    assert!(!refused.text.contains(VALUE), "{}", refused.text);
    assert_eq!(refused.error_kind, ERROR_KIND_DENIED);
    assert!(
        refused.text.contains("echoing-source") && refused.text.contains("failed to resolve"),
        "the fixed text still names the instance: {}",
        refused.text
    );
}
