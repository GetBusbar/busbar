// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

/// The two-rung authorization scope every verb requires. Mirrors 1.5.5's `Scope` exactly (a strict
/// chain: `ReadOnly` is satisfied by anything, `Full` only by `Full`) — reproduced here rather than
/// imported because this crate depends on nothing but `busbar-caps`, and the scope rule is three
/// lines of logic, not a seam worth a dependency.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerbScope {
    /// Every read, plus the two stateless dry-run POSTs (`config/validate`, `plugins/inspect`).
    ReadOnly,
    /// Every mutation.
    Full,
}

impl VerbScope {
    pub fn as_str(self) -> &'static str {
        match self {
            VerbScope::ReadOnly => "read-only",
            VerbScope::Full => "full",
        }
    }

    pub fn allows(self, needed: VerbScope) -> bool {
        match needed {
            VerbScope::ReadOnly => true,
            VerbScope::Full => self == VerbScope::Full,
        }
    }
}

/// Which group of the module doc a row belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// One of the 1.5.5 `openapi.json` operations 1.6.0 keeps: the 66, less the 14 per-kind
    /// operations (the per-kind collection routes and `/export`) removed in
    /// favour of `/kinds` (ADMIN-API-1.6 §0.2, CON-6).
    Legacy,
    /// One of the new 1.6.0 verbs.
    New,
    /// One of the five 1.6.0 ledger views.
    Ledger,
    /// One of the 1.6.0 audit-chain reads, and `/records`, the per-unit projection of the chain.
    Audit,
    /// A named surface mounted outside the admin codec, including administrative metrics.
    Named,
}

/// One row of the closed table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerbRow {
    /// The verb this row names.
    pub verb: KernelVerb,
    /// HTTP method, upper-case.
    pub method: &'static str,
    /// The absolute path, `{param}` segments and all.
    pub path: &'static str,
    /// The operation name: 1.5.5's `operationId` in snake case for a legacy row, the design's own
    /// spelling for the rest.
    pub name: &'static str,
    /// The group the row belongs to.
    pub class: Class,
    /// The scope `required_scope(method, path)` resolves to: every `GET`/`HEAD` and the two
    /// stateless dry-run POSTs are `ReadOnly`, everything else `Full`.
    pub scope: VerbScope,
    /// The verb keeps its own `Idempotency-Key` semantics (ADMIN-API-1.6 6.3), so the router layer
    /// leaves the header to it: key mint and rotate, `adjust`, `plane-record-write`, `commit-upgrade`,
    /// `ledger/amend-rate-history`.
    pub self_idempotent: bool,
    /// The admin audit action the verb records, accepted or refused, one row per request
    /// (`x-busbar-audit-action`); `None` for a verb that writes no audit row.
    pub audit_action: Option<&'static str>,
}

/// The audit action each verb records ([`VerbRow::audit_action`]). Exhaustive: a new verb does not
/// compile until it says what it records.
const fn audit_action_of(verb: KernelVerb) -> Option<&'static str> {
    use KernelVerb as V;
    Some(match verb {
        V::PutAdminAuth => "auth.admin_chain_put",
        V::PostAuthCacheFlush => "auth.cache_flush",
        V::PostConfigApply => "config.apply",
        V::PostConfigReload => "config.reload",
        V::PostConfigRollback => "config.rollback",
        V::PutConfigSettings => "config.settings",
        V::PostGroups => "group.create",
        V::DeleteGroupsName => "group.delete",
        V::PatchGroupsName => "group.patch",
        V::PutGroupsName => "group.replace",
        V::PostHooks => "hook.register",
        V::DeleteHooksName => "hook.delete",
        V::PutHooksName => "hook.replace",
        V::PatchHooksNameSettings => "hook.settings",
        V::PostKeys => "key.create",
        V::DeleteKeysId => "key.delete",
        V::PatchKeysId => "key.patch",
        V::PostKeysIdRevoke => "key.revoke",
        V::PostKeysIdRotate => "key.rotate",
        V::DeleteOverlaySection => "overlay.reset",
        V::PostPlugins => "plugin.install",
        V::PostPluginsInspect => "plugin.inspect",
        V::PostPluginsReload => "plugin.reload",
        V::PostPluginsRollback => "plugin.rollback",
        V::DeletePluginsFile => "plugin.remove",
        V::PostPluginsKindNameReopen => "plugin.reopen",
        V::PostRestart => "admin.restart",
        V::PlaneRecordWrite => "plane_record_write",
        V::ChainBreak => "chain_break",
        V::CommitUpgrade => "commit_upgrade",
        V::Adjust => "adjust",
        V::AmendRateHistory => "amend_rate_history",
        V::RecoveryList => "recovery_list",
        V::RecoveryResolve => "recovery_resolve",
        V::PutHooksNameAttachmentsTarget => "hook.attach",
        V::DeleteHooksNameAttachmentsTarget => "hook.detach",
        V::TrustApprove | V::MemberApprove => "trust_approve",
        V::TrustRevoke => "trust_revoke",
        V::GetConfig
        | V::GetConfigDiff
        | V::GetConfigSettings
        | V::PostConfigValidate
        | V::GetConfigVersions
        | V::GetConfigVersionsV
        | V::GetAdminAuth
        | V::GetAudit
        | V::GetAuth
        | V::GetInfo
        | V::GetOperationsKey
        | V::GetWhoami
        | V::GetConfigTree
        | V::GetKinds
        | V::GetKindInstances
        | V::GetKindInstance
        | V::GetKindInstanceView
        | V::GetUsage
        | V::GetOpenapiJson
        | V::GetGroups
        | V::GetGroupsName
        | V::GetGroupsNameUsage
        | V::GetHooks
        | V::GetHooksName
        | V::GetHooksNameHealth
        | V::GetHooksNameSchema
        | V::GetHooksNameStatus
        | V::GetKeys
        | V::GetKeysId
        | V::GetKeysIdUsage
        | V::GetPlugins
        | V::GetPluginsFileSchema
        | V::Verify
        | V::GetTrust
        | V::GetLedgerTotals
        | V::GetLedgerCheckpoints
        | V::GetLedgerReconciliation
        | V::GetLedgerMigration
        | V::GetLedgerRateHistory
        | V::GetAuditHead
        | V::GetAuditRange
        | V::GetAuditKeys
        | V::GetRecords
        | V::PostAuthToken
        | V::GetAuthToken
        | V::GetStats
        | V::GetHealthz
        | V::GetMetrics
        | V::GetMetricsHooks => return None,
    })
}

const fn scope_for(method: &str, path: &str) -> VerbScope {
    match (method.as_bytes(), path.as_bytes()) {
        (b"GET" | b"HEAD", _)
        | (_, b"/api/v1/admin/config/validate" | b"/api/v1/admin/plugins/inspect") => {
            VerbScope::ReadOnly
        }
        _ => VerbScope::Full,
    }
}

const fn row(
    verb: KernelVerb,
    method: &'static str,
    path: &'static str,
    name: &'static str,
    class: Class,
) -> VerbRow {
    let scope = match class {
        Class::Named => VerbScope::ReadOnly,
        _ => scope_for(method, path),
    };
    VerbRow {
        verb,
        method,
        path,
        name,
        class,
        scope,
        self_idempotent: matches!(
            verb,
            KernelVerb::PostKeys
                | KernelVerb::PostKeysIdRotate
                | KernelVerb::Adjust
                | KernelVerb::PlaneRecordWrite
                | KernelVerb::CommitUpgrade
                | KernelVerb::AmendRateHistory
        ),
        audit_action: audit_action_of(verb),
    }
}

/// The closed kernel-verb enumeration. `#[non_exhaustive]` is deliberately NOT used — a `match` on
/// it fails to compile the day an operation is added without updating the code that handles it.
/// Every variant has one row in [`TABLE`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KernelVerb {
    GetConfig,
    PostConfigApply,
    GetConfigDiff,
    PostConfigReload,
    PostConfigRollback,
    GetConfigSettings,
    PutConfigSettings,
    PostConfigValidate,
    GetConfigVersions,
    GetConfigVersionsV,

    GetAdminAuth,
    PutAdminAuth,

    GetAudit,
    GetAuth,
    PostAuthCacheFlush,
    GetInfo,
    GetOperationsKey,
    GetWhoami,
    GetConfigTree,
    GetKinds,
    GetKindInstances,
    GetKindInstance,
    GetKindInstanceView,
    GetUsage,
    GetOpenapiJson,

    GetGroups,
    PostGroups,
    DeleteGroupsName,
    GetGroupsName,
    PatchGroupsName,
    PutGroupsName,
    GetGroupsNameUsage,

    GetHooks,
    PostHooks,
    DeleteHooksName,
    GetHooksName,
    PutHooksName,
    GetHooksNameHealth,
    GetHooksNameSchema,
    PatchHooksNameSettings,
    GetHooksNameStatus,
    PutHooksNameAttachmentsTarget,
    DeleteHooksNameAttachmentsTarget,

    GetKeys,
    PostKeys,
    DeleteKeysId,
    GetKeysId,
    PatchKeysId,
    PostKeysIdRevoke,
    PostKeysIdRotate,
    GetKeysIdUsage,

    DeleteOverlaySection,

    GetPlugins,
    PostPlugins,
    PostPluginsInspect,
    PostPluginsReload,
    PostPluginsRollback,
    DeletePluginsFile,
    GetPluginsFileSchema,
    /// PLUGIN-FAULT-POLICY v3 N10: the operator's reopen of an OPEN plugin instance (never a stopped one).
    PostPluginsKindNameReopen,

    PostRestart,

    Verify,
    PlaneRecordWrite,
    ChainBreak,
    CommitUpgrade,
    Adjust,
    AmendRateHistory,
    RecoveryList,
    RecoveryResolve,
    GetTrust,
    TrustApprove,
    TrustRevoke,
    MemberApprove,

    GetLedgerTotals,
    GetLedgerCheckpoints,
    GetLedgerReconciliation,
    GetLedgerMigration,
    GetLedgerRateHistory,

    GetAuditHead,
    GetAuditRange,
    GetAuditKeys,
    GetRecords,

    PostAuthToken,
    GetAuthToken,
    GetStats,
    GetHealthz,
    GetMetrics,
    GetMetricsHooks,
}

macro_rules! table {
    ($($class:ident $verb:ident $method:literal $path:literal $name:literal;)*) => {
        &[$(row(KernelVerb::$verb, $method, $path, $name, Class::$class)),*]
    };
}

pub const TABLE: &[VerbRow] = table! {
    Legacy GetAdminAuth "GET" "/api/v1/admin/admin-auth" "get_admin_auth";
    Legacy PutAdminAuth "PUT" "/api/v1/admin/admin-auth" "put_admin_auth";
    Legacy GetAudit "GET" "/api/v1/admin/audit" "get_audit";
    Legacy GetAuth "GET" "/api/v1/admin/auth" "get_auth";
    Legacy PostAuthCacheFlush "POST" "/api/v1/admin/auth/cache/flush" "post_auth_cache_flush";
    Legacy GetConfig "GET" "/api/v1/admin/config" "get_config";
    Legacy PostConfigApply "POST" "/api/v1/admin/config/apply" "post_config_apply";
    Legacy GetConfigDiff "GET" "/api/v1/admin/config/diff" "get_config_diff";
    Legacy PostConfigReload "POST" "/api/v1/admin/config/reload" "post_config_reload";
    Legacy PostConfigRollback "POST" "/api/v1/admin/config/rollback" "post_config_rollback";
    Legacy GetConfigSettings "GET" "/api/v1/admin/config/settings" "get_config_settings";
    Legacy PutConfigSettings "PUT" "/api/v1/admin/config/settings" "put_config_settings";
    Legacy PostConfigValidate "POST" "/api/v1/admin/config/validate" "post_config_validate";
    Legacy GetConfigVersions "GET" "/api/v1/admin/config/versions" "get_config_versions";
    Legacy GetConfigVersionsV "GET" "/api/v1/admin/config/versions/{v}" "get_config_versions_v";
    Legacy GetGroups "GET" "/api/v1/admin/groups" "get_groups";
    Legacy PostGroups "POST" "/api/v1/admin/groups" "post_groups";
    Legacy DeleteGroupsName "DELETE" "/api/v1/admin/groups/{name}" "delete_groups_name";
    Legacy GetGroupsName "GET" "/api/v1/admin/groups/{name}" "get_groups_name";
    Legacy PatchGroupsName "PATCH" "/api/v1/admin/groups/{name}" "patch_groups_name";
    Legacy PutGroupsName "PUT" "/api/v1/admin/groups/{name}" "put_groups_name";
    Legacy GetGroupsNameUsage "GET" "/api/v1/admin/groups/{name}/usage" "get_groups_name_usage";
    Legacy GetHooks "GET" "/api/v1/admin/hooks" "get_hooks";
    Legacy PostHooks "POST" "/api/v1/admin/hooks" "post_hooks";
    Legacy DeleteHooksName "DELETE" "/api/v1/admin/hooks/{name}" "delete_hooks_name";
    Legacy GetHooksName "GET" "/api/v1/admin/hooks/{name}" "get_hooks_name";
    Legacy PutHooksName "PUT" "/api/v1/admin/hooks/{name}" "put_hooks_name";
    Legacy GetHooksNameHealth "GET" "/api/v1/admin/hooks/{name}/health" "get_hooks_name_health";
    Legacy GetHooksNameSchema "GET" "/api/v1/admin/hooks/{name}/schema" "get_hooks_name_schema";
    Legacy PatchHooksNameSettings "PATCH" "/api/v1/admin/hooks/{name}/settings" "patch_hooks_name_settings";
    Legacy GetHooksNameStatus "GET" "/api/v1/admin/hooks/{name}/status" "get_hooks_name_status";
    Legacy GetInfo "GET" "/api/v1/admin/info" "get_info";
    Legacy GetKeys "GET" "/api/v1/admin/keys" "get_keys";
    Legacy PostKeys "POST" "/api/v1/admin/keys" "post_keys";
    Legacy DeleteKeysId "DELETE" "/api/v1/admin/keys/{id}" "delete_keys_id";
    Legacy GetKeysId "GET" "/api/v1/admin/keys/{id}" "get_keys_id";
    Legacy PatchKeysId "PATCH" "/api/v1/admin/keys/{id}" "patch_keys_id";
    Legacy PostKeysIdRevoke "POST" "/api/v1/admin/keys/{id}/revoke" "post_keys_id_revoke";
    Legacy PostKeysIdRotate "POST" "/api/v1/admin/keys/{id}/rotate" "post_keys_id_rotate";
    Legacy GetKeysIdUsage "GET" "/api/v1/admin/keys/{id}/usage" "get_keys_id_usage";
    Legacy GetOpenapiJson "GET" "/api/v1/admin/openapi.json" "get_openapi_json";
    Legacy DeleteOverlaySection "DELETE" "/api/v1/admin/overlay/{section}" "delete_overlay_section";
    Legacy GetPlugins "GET" "/api/v1/admin/plugins" "get_plugins";
    Legacy PostPlugins "POST" "/api/v1/admin/plugins" "post_plugins";
    Legacy PostPluginsInspect "POST" "/api/v1/admin/plugins/inspect" "post_plugins_inspect";
    Legacy PostPluginsReload "POST" "/api/v1/admin/plugins/reload" "post_plugins_reload";
    Legacy PostPluginsRollback "POST" "/api/v1/admin/plugins/rollback" "post_plugins_rollback";
    Legacy DeletePluginsFile "DELETE" "/api/v1/admin/plugins/{file}" "delete_plugins_file";
    Legacy GetPluginsFileSchema "GET" "/api/v1/admin/plugins/{file}/schema" "get_plugins_file_schema";
    Legacy PostRestart "POST" "/api/v1/admin/restart" "post_restart";
    Legacy GetUsage "GET" "/api/v1/admin/usage" "get_usage";
    New Verify "GET" "/api/v1/admin/verify" "verify";
    New PlaneRecordWrite "POST" "/api/v1/admin/plane-record-write" "plane_record_write";
    New ChainBreak "POST" "/api/v1/admin/chain-break" "chain_break";
    New CommitUpgrade "POST" "/api/v1/admin/commit-upgrade" "commit_upgrade";
    New Adjust "POST" "/api/v1/admin/adjust" "adjust";
    New AmendRateHistory "POST" "/api/v1/admin/ledger/amend-rate-history" "amend_rate_history";
    New RecoveryList "POST" "/api/v1/admin/ledger/recovery/list" "recovery_list";
    New RecoveryResolve "POST" "/api/v1/admin/ledger/recovery/resolve" "recovery_resolve";
    New GetOperationsKey "GET" "/api/v1/admin/operations/{key}" "get_operations_key";
    New GetWhoami "GET" "/api/v1/admin/whoami" "get_whoami";
    New PutHooksNameAttachmentsTarget "PUT" "/api/v1/admin/hooks/{name}/attachments/{target}" "put_hooks_name_attachments_target";
    New DeleteHooksNameAttachmentsTarget "DELETE" "/api/v1/admin/hooks/{name}/attachments/{target}" "delete_hooks_name_attachments_target";
    New GetConfigTree "GET" "/api/v1/admin/config/tree" "get_config_tree";
    New GetKinds "GET" "/api/v1/admin/kinds" "get_kinds";
    New GetKindInstances "GET" "/api/v1/admin/kinds/{kind}/instances" "get_kind_instances";
    New GetKindInstance "GET" "/api/v1/admin/kinds/{kind}/instances/{id}" "get_kind_instance";
    New GetKindInstanceView "GET" "/api/v1/admin/kinds/{kind}/instances/{id}/views/{view}" "get_kind_instance_view";
    New GetTrust "GET" "/api/v1/admin/trust" "get_trust";
    New TrustApprove "POST" "/api/v1/admin/trust/approve" "trust_approve";
    New TrustRevoke "POST" "/api/v1/admin/trust/revoke" "trust_revoke";
    New MemberApprove "POST" "/api/v1/admin/{term}/{name}/approve" "member_approve";
    New PostPluginsKindNameReopen "POST" "/api/v1/admin/plugins/{kind}/{name}/reopen" "post_plugins_kind_name_reopen";
    Ledger GetLedgerTotals "GET" "/api/v1/admin/ledger/totals" "get_ledger_totals";
    Ledger GetLedgerCheckpoints "GET" "/api/v1/admin/ledger/checkpoints" "get_ledger_checkpoints";
    Ledger GetLedgerReconciliation "GET" "/api/v1/admin/ledger/reconciliation" "get_ledger_reconciliation";
    Ledger GetLedgerMigration "GET" "/api/v1/admin/ledger/migration" "get_ledger_migration";
    Ledger GetLedgerRateHistory "GET" "/api/v1/admin/ledger/rate-history" "get_ledger_rate_history";
    Audit GetAuditHead "GET" "/api/v1/admin/audit/head" "get_audit_head";
    Audit GetAuditRange "GET" "/api/v1/admin/audit/range" "get_audit_range";
    Audit GetAuditKeys "GET" "/api/v1/admin/audit/keys" "get_audit_keys";
    Audit GetRecords "GET" "/api/v1/admin/records" "get_records";
    Named PostAuthToken "POST" "/auth/token" "post_auth_token";
    Named GetAuthToken "GET" "/auth/token" "get_auth_token";
    Named GetStats "GET" "/stats" "get_stats";
    Named GetHealthz "GET" "/healthz" "get_healthz";
    Named GetMetrics "GET" "/metrics" "get_metrics";
    Named GetMetricsHooks "GET" "/metrics/hooks" "get_metrics_hooks";
};

const fn count(class: Class) -> usize {
    let mut n = 0;
    let mut i = 0;
    while i < TABLE.len() {
        if TABLE[i].class as u8 == class as u8 {
            n += 1;
        }
        i += 1;
    }
    n
}

const fn rows_of<const N: usize>(class: Class) -> [VerbRow; N] {
    let mut out = [TABLE[0]; N];
    let (mut i, mut n) = (0, 0);
    while i < TABLE.len() {
        if TABLE[i].class as u8 == class as u8 {
            out[n] = TABLE[i];
            n += 1;
        }
        i += 1;
    }
    out
}

const fn verbs_of<const N: usize>(class: Class) -> [KernelVerb; N] {
    let rows = rows_of::<N>(class);
    let mut out = [TABLE[0].verb; N];
    let mut i = 0;
    while i < N {
        out[i] = rows[i].verb;
        i += 1;
    }
    out
}

pub const LEGACY_VERBS: &[VerbRow] = &rows_of::<{ count(Class::Legacy) }>(Class::Legacy);

pub const NEW_VERBS: &[KernelVerb] = &verbs_of::<{ count(Class::New) }>(Class::New);

pub const LEDGER_VERBS: &[KernelVerb] = &verbs_of::<{ count(Class::Ledger) }>(Class::Ledger);

pub const AUDIT_VERBS: &[KernelVerb] = &verbs_of::<{ count(Class::Audit) }>(Class::Audit);

pub const NAMED_SURFACES: &[KernelVerb] = &verbs_of::<{ count(Class::Named) }>(Class::Named);

#[must_use]
pub fn row_of(verb: KernelVerb) -> Option<&'static VerbRow> {
    TABLE.iter().find(|r| r.verb == verb)
}

/// THE MUTATION BUDGET CLASS A VERB DECLARES where its path's class is not its own
/// (docs/admin-api.md, "Mutation rate limits"). The kernel's admin gate applies a declared class
/// through the verb-table seam, and [`crate::verbs`] spends the same class, so both limiters charge
/// one class. A trust approval that reaches the estate by an operator-named registration takes the
/// config budget: it can move a registration into service (`POST /{term}/{name}/approve`). A verb
/// listed nowhere spends its path's.
const DECLARED_CLASS: &[(KernelVerb, busbar_kernel::ratelimit::MutationClass)] = &[(
    KernelVerb::MemberApprove,
    busbar_kernel::ratelimit::MutationClass::Config,
)];

/// The budget class `verb` declares ([`DECLARED_CLASS`]), if it declares one.
#[must_use]
pub fn declared_class(verb: KernelVerb) -> Option<busbar_kernel::ratelimit::MutationClass> {
    DECLARED_CLASS
        .iter()
        .find(|(declared, _)| *declared == verb)
        .map(|(_, class)| *class)
}

/// Operations executed by the admin codec; authorization also includes external handlers.
pub fn admin_rows() -> impl Iterator<Item = &'static VerbRow> {
    TABLE.iter().filter(|r| r.class != Class::Named)
}

/// The admin authorization vocabulary, including handlers mounted outside the codec.
/// Other Named surfaces remain public or data-plane operations, never admin grants.
pub fn admin_grant_rows() -> impl Iterator<Item = &'static VerbRow> {
    TABLE.iter().filter(|row| {
        row.class != Class::Named
            || matches!(
                row.verb,
                KernelVerb::GetMetrics | KernelVerb::GetMetricsHooks
            )
    })
}

/// THE ROUTER'S `Idempotency-Key` RULE, in one place: the admin router's preconditions layer
/// (`v1::json::generation::preconditions`) retains and replays a keyed request when its method
/// writes (anything but `GET`/`HEAD`) and the verb it matched, if any, does not keep its own key
/// semantics ([`VerbRow::self_idempotent`]). The OpenAPI generator declares the header from the
/// same rule ([`VerbRow::layer_idempotent`]).
#[must_use]
pub fn layer_replays(method: &str, matched: Option<&VerbRow>) -> bool {
    !matches!(method, "GET" | "HEAD") && !matched.is_some_and(|row| row.self_idempotent)
}

/// The verbs the composition root answers itself (busbar `root/units_admin`: the
/// `execute_new_verb` arms and the recovery verb), never handing the request to the admin
/// router, so its preconditions layer never sees them. A key such a verb honours, it honours on
/// its own: the self-idempotent verbs, and the trust decisions through the root's replay wrapper.
const fn answered_by_root(verb: KernelVerb) -> bool {
    matches!(
        verb,
        KernelVerb::Verify
            | KernelVerb::GetTrust
            | KernelVerb::TrustApprove
            | KernelVerb::TrustRevoke
            | KernelVerb::MemberApprove
            | KernelVerb::PlaneRecordWrite
            | KernelVerb::CommitUpgrade
            | KernelVerb::Adjust
            | KernelVerb::AmendRateHistory
            | KernelVerb::ChainBreak
            | KernelVerb::PostPluginsKindNameReopen
    )
}

impl VerbRow {
    /// Whether the admin router's preconditions layer retains and replays this verb's request
    /// sent with `Idempotency-Key`: [`layer_replays`] on a verb the router serves. Every such
    /// operation declares the header in the OpenAPI document.
    #[must_use]
    pub fn layer_idempotent(&self) -> bool {
        self.class != Class::Named
            && !answered_by_root(self.verb)
            && layer_replays(self.method, Some(self))
    }
}

#[must_use]
pub fn verb_for(method: &str, path: &str) -> Option<KernelVerb> {
    admin_rows()
        .find(|r| r.method == method && r.path == path)
        .map(|r| r.verb)
}

#[must_use]
pub fn verb_name(verb: KernelVerb) -> Option<&'static str> {
    row_of(verb)
        .filter(|r| !matches!(r.class, Class::Legacy | Class::Named))
        .map(|r| r.name)
}
