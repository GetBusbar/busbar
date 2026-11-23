// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::fmt;
use std::sync::Arc;

use crate::config::transaction::TxnError;
use crate::state::App;

pub const MAX_GROUP_NAME_LEN: usize = 256;

/// A refused group change: the error path renders its message once, here.
pub(crate) fn refusal(kind: fn(String) -> TxnError, args: fmt::Arguments<'_>) -> TxnError {
    crate::cold::governance::runtime::group_provision_refusal(kind, args)
}

pub fn member_set_known(app: &App, p: &str) -> bool {
    app.engine_tables_view()
        .member_sets()
        .iter()
        .any(|(n, _)| *n == p)
}

pub fn build_with_group(
    current: &App,
    name: &str,
    cfg: crate::config::GroupCfg,
) -> Result<App, TxnError> {
    crate::off_path::governance::runtime::group_provision_build(current, name, cfg)
}

pub fn plan_mint_group(
    current: &Arc<App>,
    group: &str,
    parent: Option<&str>,
    actor: &str,
) -> Result<Option<Arc<App>>, TxnError> {
    crate::off_path::governance::runtime::group_provision_plan_mint(current, group, parent, actor)
}

pub async fn persist_provisioned_group_async(
    installed: Arc<App>,
    group: String,
    actor: String,
) -> Result<(), String> {
    let persisted = crate::config::overlay::persist_groups_async(
        installed.overlay_path.as_deref(),
        &installed.groups_registry,
        None,
        Some(&group),
        &installed.base_group_names,
    )
    .await;
    persisted.map_err(|error| {
        let resource = crate::cold::governance::runtime::group_provision_resource(&group);
        crate::audit_ring::AUDIT.record_by(
            "group.provision",
            &resource,
            crate::audit_ring::OUTCOME_REJECTED,
            &actor,
        );
        crate::cold::governance::runtime::group_provision_persist_refusal(&error)
    })
}
