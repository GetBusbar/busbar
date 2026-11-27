// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! OPERATOR-INFRASTRUCTURE R1 (INTERFACE-MOVE row 17; R1-CHECK-ENDPOINTS points 1, 4 and 7), core's words: the
//! line `--validate` prints per instance for each setting that grants private reach, and the audit row of a
//! refused private-reach check (BUSBAR-3164). The loader judges; these only say it. Config time only.

use crate::audit::auditlog::AuditRowInput;

/// The audit action of a refused private-reach check.
pub const PRIVATE_REACH_REFUSED: &str = "plugin.private_reach_refused";

/// One `--validate` line: `instance` (module `module`) reaches `host` (a `host:port`) through the endpoint setting
/// at `setting`; `host` None: the setting holds a secret reference `--validate` does not resolve, judged at open
/// (no host is shown).
#[must_use]
pub fn private_reach_line(
    instance: &str,
    module: &str,
    setting: &str,
    host: Option<&str>,
) -> String {
    let (instance, module, setting) = (
        instance.escape_debug(),
        module.escape_debug(),
        setting.escape_debug(),
    );
    match host {
        Some(host) => format!(
            "private reach: {instance} (module {module}): the setting at {setting} grants {}",
            host.escape_debug()
        ),
        None => format!(
            "private reach: {instance} (module {module}): the setting at {setting} holds a secret reference; \
             not judged: resolved at open"
        ),
    }
}

/// R1-CHECK-ENDPOINTS point 7: the one rejected row of a refused private-reach check, naming the instance and
/// the module (escaped), never the host. The loader rate-limits it per instance.
#[must_use]
pub fn private_reach_refused_row(instance: &str, module: &str) -> AuditRowInput {
    let instance = instance.escape_debug().to_string();
    AuditRowInput {
        action: PRIVATE_REACH_REFUSED.into(),
        resource: format!("plugin:{instance}"),
        outcome: "rejected".into(),
        principal: "busbar".into(),
        kind: Some("plugin".into()),
        instance: Some(instance),
        severity: "warning".into(),
        message: format!(
            "{}: module={} declares a private-reach endpoint no operator-written endpoint setting names",
            crate::diagnostics::CONFIG_PRIVATE_REACH_UNNAMED.banner(),
            module.escape_debug()
        ),
        ..Default::default()
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
mod tests {
    use super::*;

    #[test]
    fn the_validate_line_names_setting_and_host_and_never_a_secret_host() {
        assert_eq!(
            private_reach_line("store.main", "postgres", "/url", Some("db.internal:5432")),
            "private reach: store.main (module postgres): the setting at /url grants db.internal:5432"
        );
        let deferred = private_reach_line("store.main", "postgres", "/url", None);
        assert!(
            deferred.ends_with("not judged: resolved at open"),
            "{deferred}"
        );
    }

    #[test]
    fn the_refused_row_is_rejected_coded_and_escaped() {
        let row = private_reach_refused_row("store.\"x\"\n", "post\ngres");
        assert_eq!(row.action, PRIVATE_REACH_REFUSED);
        assert_eq!(row.outcome, "rejected");
        assert!(
            !row.resource.contains('\n') && !row.message.contains('\n'),
            "{row:?}"
        );
        assert!(row.message.starts_with("BUSBAR-3164"), "{}", row.message);
        assert!(crate::audit::auditlog::AUDIT_ACTIONS.contains(&PRIVATE_REACH_REFUSED));
    }
}
