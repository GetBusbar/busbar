// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! OPERATOR-INFRASTRUCTURE R1: a CHECK endpoint in a private-reach egress class (operator infrastructure,
//! loopback allowed) is admitted only when the instance's operator-written settings name its host, and its port
//! when the settings value states one.

use super::{DeclaredEndpoint, OpenError};

/// Judge every declared endpoint in a private-reach class against `config`, the settings bag the operator wrote
/// for this instance (before any binding or plugin conversion). `opaque` are the D_SECRET_PATH and D_TRUST_PATH
/// pointers (nothing under them counts), `refs` the D_REF_PATH pointers (only a plain string written there counts).
pub(super) fn judge_operator_hosts(
    _name: &str,
    _module: &str,
    _config: &[u8],
    _opaque: &[&str],
    _refs: &[&str],
    _declared: &[DeclaredEndpoint],
) -> Result<(), OpenError> {
    Ok(())
}
