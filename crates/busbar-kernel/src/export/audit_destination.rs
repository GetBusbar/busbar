// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Row 21 (INTERFACE-MOVE; designer 2 14:00 (h)): `audit: { to: store | <export instance> }` may name an export
//! instance only when its image carries the audit stream (it stated D_AUDIT at describe). Validate, boot and admin
//! apply refuse any other with the published BUSBAR-3131 (`config-export-invalid`: the instance cannot carry what
//! it is asked to). Kind-level: core reads only the instance's own statement, never a module name.

use busbar_contract::diagnostic::Coded;
use busbar_ports::export::ExportPort;

use crate::diagnostics::coded;

/// The `audit.to` word that names the store destination.
pub const STORE: &str = "store";

/// The one destination `audit.to` resolves to, decided once at config apply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditTo<'a> {
    Store,
    Export(&'a str),
}

/// Whether an opened export instance carries the audit stream (its image stated D_AUDIT).
pub fn declares_audit(port: &dyn ExportPort) -> bool {
    port.audit_bounds().is_some()
}

/// Resolve `audit.to`. `declares(name)` answers for the configured export instance `name`: None when there is no
/// such instance, else whether it carries the audit stream ([`declares_audit`]). `store` is the store; an instance
/// that does not carry the stream, or a name that is no instance, is refused with BUSBAR-3131.
pub fn audit_to<'a>(
    to: &'a str,
    declares: impl FnOnce(&str) -> Option<bool>,
) -> Result<AuditTo<'a>, Coded> {
    if to == STORE {
        return Ok(AuditTo::Store);
    }
    match declares(to) {
        Some(true) => Ok(AuditTo::Export(to)),
        Some(false) => Err(coded::config_export_invalid(format_args!(
            "audit.to: export instance `{to}` does not carry the audit stream (its plugin declares none), so it \
             cannot hold the audit record; name `store` or an export instance whose plugin declares the audit \
             stream"
        ))),
        None => Err(coded::config_export_invalid(format_args!(
            "audit.to: `{to}` is neither `store` nor an instance under `export:`"
        ))),
    }
}
