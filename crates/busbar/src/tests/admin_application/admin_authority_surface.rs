// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PERF-ADMISSION-LOCK condition 1, generated rather than listed by hand: every admin verb (the
//! closed table the admin API dispatches from, `busbar_core_admin::verb::TABLE`) and every
//! publication call site in the shipped source is classified by what it does to the authority the
//! very next data request is judged on, and each class that changes authority names the tests that
//! pin it (`admin_authority_changes`, the kernel's key-table and credential tests).
//!
//! It fails when:
//! - a verb is added: [`authority_of`] is an exhaustive `match`, so the build stops until the verb
//!   is classified;
//! - a publication call site is added, moved to another function, or removed: the source scan
//!   ([`scan`]) finds every call of a publication entry ([`ENTRIES`]) outside test code and must
//!   find exactly [`SITES`];
//! - a verb is classified as publishing but reaches no publication site, or reaches one while
//!   classified as changing nothing;
//! - a named test does not exist as a test function in its file.

use busbar_core_admin::verb::{KernelVerb, TABLE};

/// One test that pins an authority change: the file (from the workspace root) and the function.
type Pin = (&'static str, &'static str);

const AUTHORITY_CHANGES: &str =
    "crates/busbar/src/tests/admin_application/admin_authority_changes.rs";
const BOUND_KEYS: &str = "crates/busbar-kernel/src/tests/bound_key_tests.rs";
const CURRENT_CREDENTIAL: &str =
    "crates/busbar-kernel/src/governance/tests/current_credential_tests.rs";

/// What every publication pins: a new App is judged by its own bindings from the next admission
/// (its key table starts empty), end to end through `POST config/apply` and in the kernel.
const PUBLICATION_PINS: &[Pin] = &[
    (
        AUTHORITY_CHANGES,
        "a_role_binding_edit_through_config_apply_judges_the_next_request_by_the_new_bindings",
    ),
    (
        BOUND_KEYS,
        "each_generation_judges_the_principal_by_its_own_bindings",
    ),
    (
        BOUND_KEYS,
        "a_binding_edit_on_a_warm_app_judges_the_next_admission_by_the_edit",
    ),
];

/// What a write of the declared grant kinds (the process-wide input of the key table) pins: the
/// next admission is judged by the kinds it wrote.
const KINDS_PINS: &[Pin] = &[
    (
        BOUND_KEYS,
        "a_kind_declared_after_first_use_is_granted_from_then_on",
    ),
    (
        BOUND_KEYS,
        "a_registered_plane_publication_judges_the_next_admission_by_the_planes_it_publishes",
    ),
];

const REVOKE: Pin = (
    AUTHORITY_CHANGES,
    "a_key_revoked_through_the_admin_api_is_refused_on_the_next_request",
);
const ROTATE: Pin = (
    AUTHORITY_CHANGES,
    "a_key_rotated_through_the_admin_api_retires_the_old_token_on_the_next_request",
);
const DELETE: Pin = (
    AUTHORITY_CHANGES,
    "a_key_deleted_through_the_admin_api_is_refused_on_the_next_request",
);
const DISABLE: Pin = (
    AUTHORITY_CHANGES,
    "a_key_disabled_through_the_admin_api_is_refused_on_the_next_request",
);
const SCOPE_AND_GROUP: Pin = (
    CURRENT_CREDENTIAL,
    "a_scope_and_group_edit_through_the_admin_effect_judges_the_next_request",
);

/// What a verb does to the authority the next data request is judged on.
#[derive(Debug, Clone, Copy)]
enum Authority {
    /// It publishes a new App (through a site of [`SITES`] naming it): every input of the
    /// role-binding key table may change, and the new App's table starts empty
    /// ([`PUBLICATION_PINS`]).
    Publishes,
    /// It changes authority the next request reads outside a new App (a stored key, the declared
    /// kinds): the tests that pin that the very next request sees it.
    Changes(&'static [Pin]),
    /// It changes no authority a data request is judged on: why.
    Unchanged(&'static str),
}

const READ: Authority = Authority::Unchanged("a read or a dry run: changes nothing");
const LEDGER: Authority = Authority::Unchanged(
    "writes plane records, the ledger or the audit chain: none is an input of a key's standing or \
     of the role-binding key table",
);

/// Every verb, classified. Exhaustive: a new verb does not build until it is classified here.
fn authority_of(verb: KernelVerb) -> Authority {
    use Authority::{Changes, Publishes, Unchanged};
    use KernelVerb as V;
    match verb {
        V::PostConfigApply
        | V::PostConfigReload
        | V::PostConfigRollback
        | V::PutConfigSettings
        | V::DeleteOverlaySection
        | V::PutAdminAuth
        | V::PostGroups
        | V::DeleteGroupsName
        | V::PatchGroupsName
        | V::PutGroupsName
        | V::PostHooks
        | V::DeleteHooksName
        | V::PutHooksName
        | V::PatchHooksNameSettings
        | V::PutHooksNameAttachmentsTarget
        | V::DeleteHooksNameAttachmentsTarget
        | V::PostPlugins
        | V::PostPluginsReload
        | V::PostPluginsRollback
        | V::DeletePluginsFile => Publishes,
        // A stored key: re-read as it stands on every request, never in the key table. A mint is
        // pinned by every key test (minted, then admitted).
        V::PostKeys => Changes(&[REVOKE, ROTATE, DELETE, DISABLE]),
        V::PatchKeysId => Changes(&[DISABLE, SCOPE_AND_GROUP]),
        V::PostKeysIdRevoke => Changes(&[REVOKE]),
        V::PostKeysIdRotate => Changes(&[ROTATE]),
        V::DeleteKeysId => Changes(&[DELETE]),
        // A restored store holds the keys as they stood: each is re-read on the next request.
        V::StoreRestore => Changes(&[REVOKE, SCOPE_AND_GROUP]),
        // What a trust ruling moves into or out of service reaches admission only as declared
        // grant kinds, whose every writer advances the kinds epoch (the kinds sites below).
        V::TrustApprove | V::TrustRevoke | V::MemberApprove => Changes(KINDS_PINS),
        V::PostAuthCacheFlush => Unchanged(
            "drops cached verdicts: the next request is judged afresh on the authority as it stands",
        ),
        V::PostAuthToken => Unchanged(
            "mints a token carrying authority its principal already holds; the token is checked \
             against the store on every request, never through the role-binding key table",
        ),
        V::PostPluginsKindNameReopen => Unchanged(
            "lets an open plugin instance serve again: no key, grant or kind a data request is judged on \
             changes, and no App is published",
        ),
        V::PostRestart => Unchanged(
            "drains and exits the process: the next process boots a new App (its transaction \
             publishes nothing; see SITES)",
        ),
        V::PlaneRecordWrite
        | V::ChainBreak
        | V::CommitUpgrade
        | V::Adjust
        | V::AmendRateHistory
        | V::RecoveryList
        | V::RecoveryResolve => LEDGER,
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
        | V::PostPluginsInspect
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
        | V::GetAuthToken
        | V::GetStats
        | V::GetHealthz
        | V::GetMetrics
        | V::GetMetricsHooks => READ,
    }
}

/// The calls that publish, or reach a publication: the App handle's publication methods, the
/// configuration transaction that every admin publication runs in, the admin wrappers of that
/// transaction (`apply`, scanned in `busbar-core-admin/src/v1/json` only), and the writers of the
/// declared grant kinds. `swap` counts only when awaited (the App handle's; an atomic's is not).
const ENTRIES: &[&str] = &[
    "swap",
    "swap_with_commit",
    "commit_and_swap",
    "commit_rates_and_swap",
    "reload_rates_and_swap",
    "config_transaction",
    "config_reload_transaction",
    "apply",
    "install_described_planes",
    "declare_root_term",
    "publish_planes",
];

/// The admin wrappers of the configuration transaction are called `apply`; only there is a call of
/// that name a publication site.
const WRAPPERS: &str = "crates/busbar-core-admin/src/v1/json/";

/// What a publication site is.
#[derive(Debug, Clone, Copy)]
enum Kind {
    /// The shared publication path itself: every publication below passes here.
    Funnel,
    /// Reached by these verbs.
    Verbs(&'static [KernelVerb]),
    /// A publication no verb of the table names: what reaches it. Pinned as every publication is.
    Publishes(&'static str),
    /// Runs in the transaction but publishes nothing: why.
    NoPublication(&'static str),
    /// Writes the declared grant kinds ([`KINDS_PINS`]).
    Kinds,
}

/// One publication call site: file (from the workspace root), enclosing function, entry called,
/// how many such calls, and what it is.
type Site = (&'static str, &'static str, &'static str, usize, Kind);

const ADMIN_JSON: &str = "crates/busbar-core-admin/src/v1/json/handlers.rs";
const NAMED_MAP: &str = "crates/busbar-core-admin/src/v1/json/named_map.rs";
const CONFIG_DOCUMENT: &str = "crates/busbar-core-admin/src/v1/json/config_document.rs";
const NAMED_MAP_SECTIONS: Kind = Kind::Publishes(
    "the plane named-map sections (PUT, PATCH settings and DELETE of a plane section's entry), \
     served beside the verb table (busbar_core_admin::transport, named_map::serves)",
);

const SITES: &[Site] = &[
    (
        "crates/busbar-kernel/src/state.rs",
        "swap",
        "swap_with_commit",
        1,
        Kind::Funnel,
    ),
    (
        "crates/busbar-kernel/src/state.rs",
        "commit_and_swap",
        "swap_with_commit",
        1,
        Kind::Funnel,
    ),
    (
        "crates/busbar-kernel/src/state.rs",
        "publish_rates_and_swap",
        "swap_with_commit",
        1,
        Kind::Funnel,
    ),
    (
        "crates/busbar-kernel/src/state.rs",
        "admit_current",
        "swap_with_commit",
        1,
        Kind::Publishes(
            "the kernel's own test build only (a `#[cfg(test)]` statement, absent from every \
             shipped binary; no verb reaches it): an armed `state::OVERLAP_NEXT_ADMISSION` \
             republishes a copy of the serving App between an admission's decision and its \
             check, so the pass is discarded and the admission is refused stale \
             (auth/tests/issued_by_core.rs \
             an_overlapped_admission_answers_the_stale_reason_not_the_discarded_pass, \
             native_upgrade_tests.rs \
             an_overlapped_upgrade_or_core_key_admission_answers_the_stale_reason)",
        ),
    ),
    (
        "crates/busbar-kernel/src/config/transaction.rs",
        "apply",
        "commit_rates_and_swap",
        2,
        Kind::Funnel,
    ),
    (
        "crates/busbar-kernel/src/config/transaction.rs",
        "apply",
        "reload_rates_and_swap",
        2,
        Kind::Funnel,
    ),
    (
        "crates/busbar-kernel/src/config/transaction.rs",
        "apply",
        "commit_and_swap",
        2,
        Kind::Funnel,
    ),
    (
        "crates/busbar-kernel/src/off_path/auth/keys.rs",
        "ensure_leaf",
        "config_transaction",
        1,
        Kind::Publishes(
            "self-serve key provisioning installs the group leaf a minted key joins (a new App)",
        ),
    ),
    (
        "crates/busbar-kernel/src/plane_driver/port_routes.rs",
        "declare_described_kinds",
        "declare_root_term",
        1,
        Kind::Kinds,
    ),
    (
        "crates/busbar/src/root/boot/images.rs",
        "publish_planes",
        "install_described_planes",
        1,
        Kind::Kinds,
    ),
    (
        "crates/busbar-core-admin/src/keys.rs",
        "create_key_owned",
        "config_transaction",
        1,
        Kind::Verbs(&[KernelVerb::PostKeys]),
    ),
    (
        "crates/busbar-core-admin/src/keys.rs",
        "update_key_owned",
        "config_transaction",
        1,
        Kind::Verbs(&[KernelVerb::PatchKeysId]),
    ),
    (
        NAMED_MAP,
        "read_snapshot",
        "config_transaction",
        1,
        Kind::NoPublication("reads a definition"),
    ),
    (
        NAMED_MAP,
        "apply",
        "config_transaction",
        1,
        NAMED_MAP_SECTIONS,
    ),
    (NAMED_MAP, "put", "apply", 1, NAMED_MAP_SECTIONS),
    (NAMED_MAP, "patch_settings", "apply", 1, NAMED_MAP_SECTIONS),
    (NAMED_MAP, "delete", "apply", 1, NAMED_MAP_SECTIONS),
    (
        CONFIG_DOCUMENT,
        "apply",
        "config_transaction",
        1,
        Kind::Verbs(&[
            KernelVerb::PutConfigSettings,
            KernelVerb::PutHooksNameAttachmentsTarget,
            KernelVerb::DeleteHooksNameAttachmentsTarget,
        ]),
    ),
    (
        CONFIG_DOCUMENT,
        "put",
        "apply",
        1,
        Kind::Verbs(&[KernelVerb::PutConfigSettings]),
    ),
    (
        "crates/busbar-core-admin/src/v1/json/instance_settings.rs",
        "put",
        "apply",
        1,
        Kind::Verbs(&[KernelVerb::PutConfigSettings]),
    ),
    (
        "crates/busbar-core-admin/src/v1/json/hook_attachments.rs",
        "edit",
        "apply",
        1,
        Kind::Verbs(&[
            KernelVerb::PutHooksNameAttachmentsTarget,
            KernelVerb::DeleteHooksNameAttachmentsTarget,
        ]),
    ),
    (
        ADMIN_JSON,
        "install_plugin",
        "config_transaction",
        1,
        Kind::Verbs(&[KernelVerb::PostPlugins]),
    ),
    (
        ADMIN_JSON,
        "remove_plugin",
        "config_transaction",
        1,
        Kind::Verbs(&[KernelVerb::DeletePluginsFile]),
    ),
    (
        ADMIN_JSON,
        "reload_plugins",
        "config_reload_transaction",
        1,
        Kind::Verbs(&[KernelVerb::PostPluginsReload]),
    ),
    (
        ADMIN_JSON,
        "rollback_plugin",
        "config_transaction",
        1,
        Kind::Verbs(&[KernelVerb::PostPluginsRollback]),
    ),
    (
        ADMIN_JSON,
        "register_hook",
        "config_transaction",
        1,
        Kind::Verbs(&[KernelVerb::PostHooks]),
    ),
    (
        ADMIN_JSON,
        "put_hook",
        "config_transaction",
        1,
        Kind::Verbs(&[KernelVerb::PutHooksName]),
    ),
    (
        ADMIN_JSON,
        "delete_hook",
        "config_transaction",
        1,
        Kind::Verbs(&[KernelVerb::DeleteHooksName]),
    ),
    (
        ADMIN_JSON,
        "patch_hook_settings",
        "config_transaction",
        1,
        Kind::Verbs(&[KernelVerb::PatchHooksNameSettings]),
    ),
    (
        ADMIN_JSON,
        "register_group",
        "config_transaction",
        1,
        Kind::Verbs(&[KernelVerb::PostGroups]),
    ),
    (
        ADMIN_JSON,
        "put_group",
        "config_transaction",
        1,
        Kind::Verbs(&[KernelVerb::PutGroupsName]),
    ),
    (
        ADMIN_JSON,
        "patch_group",
        "config_transaction",
        1,
        Kind::Verbs(&[KernelVerb::PatchGroupsName]),
    ),
    (
        ADMIN_JSON,
        "delete_group",
        "config_transaction",
        1,
        Kind::Verbs(&[KernelVerb::DeleteGroupsName]),
    ),
    (
        ADMIN_JSON,
        "reset_overlay_section",
        "config_transaction",
        1,
        Kind::Verbs(&[KernelVerb::DeleteOverlaySection]),
    ),
    (
        ADMIN_JSON,
        "rollback_config",
        "config_transaction",
        1,
        Kind::Verbs(&[KernelVerb::PostConfigRollback]),
    ),
    (
        ADMIN_JSON,
        "put_auth",
        "config_transaction",
        1,
        Kind::Verbs(&[KernelVerb::PutAdminAuth]),
    ),
    (
        ADMIN_JSON,
        "reload_config",
        "config_reload_transaction",
        1,
        Kind::Verbs(&[KernelVerb::PostConfigReload]),
    ),
    (
        ADMIN_JSON,
        "restart",
        "config_reload_transaction",
        1,
        Kind::NoPublication("serializes the drain with publications; its body answers a value"),
    ),
    (
        ADMIN_JSON,
        "apply_config",
        "config_transaction",
        1,
        Kind::Verbs(&[KernelVerb::PostConfigApply]),
    ),
    (
        ADMIN_JSON,
        "get_config_settings",
        "config_transaction",
        1,
        Kind::NoPublication("reads the settings under the transaction"),
    ),
    (
        ADMIN_JSON,
        "put_config_settings",
        "config_transaction",
        1,
        Kind::Verbs(&[KernelVerb::PutConfigSettings]),
    ),
];

/// Every test-only source is skipped: `tests` directories, `*_tests.rs` and `tests.rs`, these
/// test-support files, and every item under a `cfg` that names `test` or `test-support`.
const TEST_SUPPORT_FILES: &[&str] = &[
    "test_hooks.rs",
    "test_support.rs",
    "test_backend.rs",
    "store_kit.rs",
];

fn workspace() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn sources(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("read {}: {e}", dir.display()))
        .map(|entry| entry.expect("a source entry").path())
        .collect();
    entries.sort();
    for path in entries {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        if path.is_dir() {
            if name != "tests" {
                sources(&path, out);
            }
        } else if name.ends_with(".rs")
            && !name.ends_with("_tests.rs")
            && name != "tests.rs"
            && !TEST_SUPPORT_FILES.contains(&name)
        {
            out.push(path);
        }
    }
}

/// Whether `attrs` hold a `cfg` naming `test` or `test-support` without `not`.
fn test_only(attrs: &[syn::Attribute]) -> bool {
    attrs.iter().any(|attr| {
        attr.path().is_ident("cfg")
            && matches!(&attr.meta, syn::Meta::List(list) if {
                let text = list.tokens.to_string();
                text.contains("test") && !text.contains("not")
            })
    })
}

/// The publication call sites of one file: (enclosing function, entry) for each call.
struct Calls<'a> {
    wrappers: bool,
    within: Vec<String>,
    found: &'a mut Vec<(String, String)>,
}

impl Calls<'_> {
    fn record(&mut self, entry: &syn::Ident) {
        let entry = entry.to_string();
        if ENTRIES.contains(&entry.as_str()) && (entry != "apply" || self.wrappers) {
            let within = self.within.last().cloned().unwrap_or_default();
            self.found.push((within, entry));
        }
    }
}

impl<'ast> syn::visit::Visit<'ast> for Calls<'_> {
    fn visit_item(&mut self, node: &'ast syn::Item) {
        let attrs = match node {
            syn::Item::Fn(item) => &item.attrs,
            syn::Item::Mod(item) => &item.attrs,
            syn::Item::Impl(item) => &item.attrs,
            syn::Item::Trait(item) => &item.attrs,
            _ => return syn::visit::visit_item(self, node),
        };
        if !test_only(attrs) {
            syn::visit::visit_item(self, node);
        }
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        self.within.push(node.sig.ident.to_string());
        syn::visit::visit_item_fn(self, node);
        self.within.pop();
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        if test_only(&node.attrs) {
            return;
        }
        self.within.push(node.sig.ident.to_string());
        syn::visit::visit_impl_item_fn(self, node);
        self.within.pop();
    }

    fn visit_trait_item_fn(&mut self, node: &'ast syn::TraitItemFn) {
        self.within.push(node.sig.ident.to_string());
        syn::visit::visit_trait_item_fn(self, node);
        self.within.pop();
    }

    fn visit_expr_await(&mut self, node: &'ast syn::ExprAwait) {
        if let syn::Expr::MethodCall(call) = &*node.base {
            if call.method == "swap" {
                self.record(&call.method);
            }
        }
        syn::visit::visit_expr_await(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        if node.method != "swap" && node.method != "publish_planes" && node.method != "apply" {
            self.record(&node.method);
        }
        syn::visit::visit_expr_method_call(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if let syn::Expr::Path(func) = &*node.func {
            if let Some(last) = func.path.segments.last() {
                if last.ident != "swap" {
                    self.record(&last.ident);
                }
            }
        }
        syn::visit::visit_expr_call(self, node);
    }
}

/// Every publication call site in the shipped source, counted per (file, function, entry).
fn scan() -> std::collections::BTreeMap<(String, String, String), usize> {
    let root = workspace();
    let mut crates: Vec<_> = std::fs::read_dir(root.join("crates"))
        .expect("read crates/")
        .map(|entry| entry.expect("a crate").path().join("src"))
        .filter(|src| src.is_dir())
        .collect();
    crates.sort();
    let mut files = Vec::new();
    for src in &crates {
        sources(src, &mut files);
    }
    let mut sites = std::collections::BTreeMap::new();
    let mut unparsed = Vec::new();
    for path in files {
        let rel = path
            .strip_prefix(&root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");
        let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {rel}: {e}"));
        let Ok(file) = syn::parse_file(&text) else {
            // A fragment included elsewhere: refused only if it names an entry.
            if ENTRIES
                .iter()
                .filter(|entry| !matches!(**entry, "swap" | "apply"))
                .any(|entry| text.contains(entry))
            {
                unparsed.push(rel);
            }
            continue;
        };
        let mut found = Vec::new();
        let mut calls = Calls {
            wrappers: rel.starts_with(WRAPPERS),
            within: Vec::new(),
            found: &mut found,
        };
        syn::visit::Visit::visit_file(&mut calls, &file);
        for (within, entry) in found {
            *sites.entry((rel.clone(), within, entry)).or_insert(0) += 1;
        }
    }
    assert!(
        unparsed.is_empty(),
        "sources that do not parse alone but name a publication entry: {unparsed:?}"
    );
    sites
}

/// The test functions of `file` (from the workspace root).
fn tests_in(file: &str) -> std::collections::BTreeSet<String> {
    struct Tests(std::collections::BTreeSet<String>);
    impl<'ast> syn::visit::Visit<'ast> for Tests {
        fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
            if node.attrs.iter().any(|attr| {
                attr.path()
                    .segments
                    .last()
                    .is_some_and(|last| last.ident == "test")
            }) {
                self.0.insert(node.sig.ident.to_string());
            }
            syn::visit::visit_item_fn(self, node);
        }
    }
    let text = std::fs::read_to_string(workspace().join(file))
        .unwrap_or_else(|e| panic!("read {file}: {e}"));
    let parsed = syn::parse_file(&text).unwrap_or_else(|e| panic!("{file}: {e}"));
    let mut tests = Tests(std::collections::BTreeSet::new());
    syn::visit::Visit::visit_file(&mut tests, &parsed);
    tests.0
}

#[test]
fn every_publication_site_in_the_source_is_classified_and_none_is_stale() {
    for (file, within, entry, _, kind) in SITES {
        if let Kind::Publishes(why) | Kind::NoPublication(why) = kind {
            assert!(
                !why.is_empty(),
                "{file} {within} {entry}: say what reaches it"
            );
        }
    }
    let found = scan();
    let mut listed = std::collections::BTreeMap::new();
    for (file, within, entry, count, _) in SITES {
        *listed
            .entry((file.to_string(), within.to_string(), entry.to_string()))
            .or_insert(0) += count;
    }
    let unlisted: Vec<_> = found
        .iter()
        .filter(|(site, count)| listed.get(*site) != Some(*count))
        .collect();
    let stale: Vec<_> = listed
        .iter()
        .filter(|(site, count)| found.get(*site) != Some(*count))
        .collect();
    assert!(
        unlisted.is_empty() && stale.is_empty(),
        "the publication call sites differ from SITES. A new or moved site needs its class (the \
         verbs that reach it, or why it publishes nothing) and, if it changes authority, a test of \
         the next request.\nin the source, not as listed: {unlisted:#?}\nlisted, not in the \
         source: {stale:#?}"
    );
}

#[test]
fn every_admin_verb_is_classified_by_its_publication_sites_and_pinned_by_a_test() {
    let reached: Vec<KernelVerb> = SITES
        .iter()
        .filter_map(|site| match site.4 {
            Kind::Verbs(verbs) => Some(verbs),
            _ => None,
        })
        .flatten()
        .copied()
        .collect();
    let mut wrong = Vec::new();
    let mut pins: Vec<Pin> = PUBLICATION_PINS.to_vec();
    pins.extend_from_slice(KINDS_PINS);
    for row in TABLE {
        let reaches = reached.contains(&row.verb);
        match authority_of(row.verb) {
            Authority::Publishes if !reaches => wrong.push(format!(
                "{:?} ({} {}) is classified as publishing but reaches no publication site: if it \
                 changes authority without a new App it needs its own test",
                row.verb, row.method, row.path
            )),
            Authority::Unchanged(why) if reaches => wrong.push(format!(
                "{:?} ({} {}) reaches a publication site but is classified as changing nothing \
                 ({why})",
                row.verb, row.method, row.path
            )),
            Authority::Changes(tests) => {
                if tests.is_empty() {
                    wrong.push(format!(
                        "{:?} changes authority and names no test",
                        row.verb
                    ));
                }
                pins.extend_from_slice(tests);
            }
            _ => {}
        }
    }
    let mut files: Vec<&str> = pins.iter().map(|(file, _)| *file).collect();
    files.sort();
    files.dedup();
    for file in files {
        let tests = tests_in(file);
        for (_, name) in pins.iter().filter(|(pinned, _)| *pinned == file) {
            if !tests.contains(*name) {
                wrong.push(format!("{file} has no test `{name}`"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
