// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE STATED AUTHORIZATION ORIGIN (INTERFACE-MOVE row 26), core's words: the line `--validate` prints per auth
//! instance for where its browser login's origin comes from, and the audit row written when the origin an
//! instance's plugin states at open changes between generations. The loader judges and pins
//! (`busbar_plugin_loader::instance::authorization`); these only say it. Config time only.

use crate::audit::auditlog::AuditRowInput;

/// The audit action of a stated authorization origin that changed between generations.
pub const AUTHORIZATION_ORIGIN_CHANGED: &str = "plugin.authorization_origin_changed";

/// One `--validate` line per auth instance (designer 2A-move 16:21): `setting` Some with `origin` Some, the
/// operator's value at that setting is the pin; `setting` Some with `origin` None, the value there pins nothing;
/// `setting` None, the pin is whatever the plugin states at open, which `--validate` (it opens nothing) cannot know.
#[must_use]
pub fn authorization_origin_line(
    instance: &str,
    module: &str,
    setting: Option<&str>,
    origin: Option<&str>,
) -> String {
    let (instance, module) = (instance.escape_debug(), module.escape_debug());
    match (setting, origin) {
        (Some(setting), Some(origin)) => format!(
            "browser-redirect pin: {instance} (module {module}): operator setting {} {}",
            setting.escape_debug(),
            origin.escape_debug()
        ),
        (Some(setting), None) => format!(
            "browser-redirect pin: {instance} (module {module}): operator setting {} pins no origin (it is not \
             an absolute https URL, http only on a loopback host, with no user info)",
            setting.escape_debug()
        ),
        (None, _) => format!(
            "browser-redirect pin: {instance} (module {module}): stated at open (not known to --validate)"
        ),
    }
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
    let instance = instance.escape_debug().to_string();
    let shown = |origin: Option<&str>| {
        origin.map_or_else(|| "none".to_owned(), |o| o.escape_debug().to_string())
    };
    AuditRowInput {
        action: AUTHORIZATION_ORIGIN_CHANGED.into(),
        resource: format!("plugin:{instance}"),
        outcome: "applied".into(),
        principal: "busbar".into(),
        kind: Some("plugin".into()),
        message: format!(
            "{instance}: module={}: the authorization origin its plugin states at open changed from {} to {} (recorded at install, \
             before the listeners bind)",
            module.escape_debug(),
            shown(before),
            shown(after)
        ),
        instance: Some(instance),
        severity: "warning".into(),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_validate_line_says_where_the_origin_comes_from() {
        // Designer 2A-move 16:21: "browser-redirect pin: operator setting <origin> | stated at open (not known to
        // --validate)", one line per auth instance.
        assert_eq!(
            authorization_origin_line(
                "oidc",
                "busbar-auth-oidc",
                Some("/authorization_endpoint"),
                Some("https://login.example.org")
            ),
            "browser-redirect pin: oidc (module busbar-auth-oidc): operator setting /authorization_endpoint \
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
                "browser-redirect pin: oidc (module busbar-auth-oidc): operator setting /authorization_endpoint \
                 pins no origin"
            ),
            "{unusable}"
        );
        assert_eq!(
            authorization_origin_line("oidc", "busbar-auth-oidc", None, None),
            "browser-redirect pin: oidc (module busbar-auth-oidc): stated at open (not known to --validate)"
        );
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
        // 2A 16:21 R5a: the row records an install. Designer 2B 16:26 / 2A 19:09: never "before the listeners bind"
        // (false on a reload, where the listeners are already bound): the row says only that it records an install.
        assert!(
            row.message.ends_with("(recorded at install)"),
            "{}",
            row.message
        );
        assert!(!row.message.contains("listeners"), "{}", row.message);
        let first = origin_changed_row("oidc", "m", None, Some("https://b.example"));
        assert!(
            first.message.contains("from none to https://b.example"),
            "{}",
            first.message
        );
        assert!(crate::audit::auditlog::AUDIT_ACTIONS.contains(&AUTHORIZATION_ORIGIN_CHANGED));
    }
}
