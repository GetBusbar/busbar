// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE STATED AUTHORIZATION ORIGIN (INTERFACE-MOVE row 26), core's words: the line `--validate` prints per auth
//! instance for where its browser login's origin comes from, and the audit row written when the origin an
//! instance's plugin states at open changes between generations. The loader judges and pins
//! (`busbar_plugin_loader::instance::authorization`); these only say it. Config time only.

use crate::audit::auditlog::AuditRowInput;

/// The audit action of a stated authorization origin that changed between generations.
pub const AUTHORIZATION_ORIGIN_CHANGED: &str = "plugin.authorization_origin_changed";

/// One `--validate` line for `instance` (module `module`): `setting` Some with `origin` Some, the operator's value
/// at that setting pins that origin; `setting` Some with `origin` None, the value there pins nothing; `setting`
/// None, no setting names one and the plugin may state it at open.
#[must_use]
pub fn authorization_origin_line(
    instance: &str,
    module: &str,
    setting: Option<&str>,
    origin: Option<&str>,
) -> String {
    let _ = (instance, module, setting, origin);
    String::new()
}

/// The one row of a stated authorization origin that changed between two generations of `instance` (module
/// `module`): `before` and `after` the origins stated (None: that generation stated none), all escaped.
#[must_use]
pub fn origin_changed_row(
    instance: &str,
    module: &str,
    before: Option<&str>,
    after: Option<&str>,
) -> AuditRowInput {
    let _ = (instance, module, before, after);
    AuditRowInput::default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_validate_line_says_where_the_origin_comes_from() {
        assert_eq!(
            authorization_origin_line(
                "oidc",
                "busbar-auth-oidc",
                Some("/authorization_endpoint"),
                Some("https://login.example.org")
            ),
            "authorization origin: oidc (module busbar-auth-oidc): the setting at /authorization_endpoint pins \
             https://login.example.org"
        );
        let unusable = authorization_origin_line(
            "oidc",
            "busbar-auth-oidc",
            Some("/authorization_endpoint"),
            None,
        );
        assert!(
            unusable.starts_with(
                "authorization origin: oidc (module busbar-auth-oidc): the setting at /authorization_endpoint \
                 pins no origin"
            ),
            "{unusable}"
        );
        let at_open = authorization_origin_line("oidc", "busbar-auth-oidc", None, None);
        assert!(
            at_open.starts_with(
                "authorization origin: oidc (module busbar-auth-oidc): no setting names one;"
            ),
            "{at_open}"
        );
        assert!(at_open.contains("states it at open"), "{at_open}");
    }

    #[test]
    fn the_change_row_names_both_origins_escaped() {
        let row = origin_changed_row(
            "oidc\n\"x\"",
            "busbar-auth-oidc",
            Some("https://a.example"),
            Some("https://b.example\n"),
        );
        assert_eq!(row.action, AUTHORIZATION_ORIGIN_CHANGED);
        assert_eq!(row.outcome, "applied");
        assert_eq!(row.severity, "warning");
        assert_eq!(row.kind.as_deref(), Some("plugin"));
        assert!(
            !row.resource.contains('\n') && !row.message.contains('\n'),
            "{row:?}"
        );
        assert!(
            row.message
                .contains("from https://a.example to https://b.example"),
            "{}",
            row.message
        );
        let first = origin_changed_row("oidc", "m", None, Some("https://b.example"));
        assert!(
            first.message.contains("from none to https://b.example"),
            "{}",
            first.message
        );
        assert!(crate::audit::auditlog::AUDIT_ACTIONS.contains(&AUTHORIZATION_ORIGIN_CHANGED));
    }
}
