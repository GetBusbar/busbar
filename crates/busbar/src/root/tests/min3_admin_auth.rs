// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

fn grants() -> BTreeMap<Box<str>, BTreeSet<Box<str>>> {
    BTreeMap::from([("reader".into(), BTreeSet::from(["signed".into()]))])
}

fn instance<'a>(name: &'a str, id: u64, kind: Option<&'a str>) -> GrantInstance<'a> {
    GrantInstance {
        name,
        id,
        kind,
        verifies: true,
    }
}

#[test]
fn issued_grants_require_explicit_matching_instance_kind_and_custody() {
    let allowed =
        resolve_grants(&grants(), [instance("reader", 41, Some("signed"))], true).unwrap();
    assert_eq!(
        allowed,
        BTreeMap::from([(41, BTreeSet::from(["signed".into()]))])
    );
    let no_grants = resolve_grants(
        &BTreeMap::new(),
        [instance("reader", 41, Some("signed"))],
        false,
    )
    .unwrap();
    assert!(no_grants.is_empty(), "a describe grants nothing");
    for opened in [
        vec![],
        vec![instance("other", 41, Some("signed"))],
        vec![instance("reader", 41, Some("other"))],
        vec![instance("reader", 41, None)],
        vec![instance("reader", 0, Some("signed"))],
        vec![GrantInstance {
            verifies: false,
            ..instance("reader", 41, Some("signed"))
        }],
    ] {
        assert!(resolve_grants(&grants(), opened, true).is_err());
    }
    assert!(resolve_grants(&grants(), [instance("reader", 41, Some("signed"))], false).is_err());
}

#[test]
fn issued_grants_refuse_duplicate_runtime_reservations_and_builtin_keys() {
    for opened in [
        vec![
            instance("reader", 41, Some("signed")),
            instance("reader", 42, Some("signed")),
        ],
        vec![
            instance("reader", 41, Some("signed")),
            instance("other", 41, Some("signed")),
        ],
    ] {
        assert!(resolve_grants(&grants(), opened, true).is_err());
    }
    let keys = BTreeMap::from([(
        busbar_kernel::config::KEYS_MODULE.into(),
        BTreeSet::from(["signed".into()]),
    )]);
    assert!(resolve_grants(
        &keys,
        [instance(
            busbar_kernel::config::KEYS_MODULE,
            41,
            Some("signed")
        )],
        true
    )
    .is_err());
}

#[test]
fn issued_grants_keep_explicit_empty_policy_without_inventing_custody() {
    let empty = BTreeMap::from([("reader".into(), BTreeSet::new())]);
    assert!(
        resolve_grants(&empty, [instance("reader", 41, None)], false)
            .unwrap()
            .get(&41)
            .unwrap()
            .is_empty()
    );
    assert!(
        resolve_grants(&empty, [], false).is_err(),
        "explicit policy still names an actual instance"
    );
}

/// A deployment of the operator-credential reload test: the operator credential is the definition
/// whose settings digest is `token`'s, or, with `None`, the default chain's bare operator with no
/// definition.
fn operator_deployment(operator: &str, token: Option<&str>) -> busbar_kernel::config::RootCfg {
    crate::root::linked::register_stores();
    // Written as the operator writes it: config.yaml text.
    let mut document = format!(
        "providers: {{}}\nstore:\n  module: memory\nauth:\n  chain: []\n  \
         admin_auth: [\"{operator}\"]\n"
    );
    if let Some(token) = token {
        let digest = crate::root::test_plugins::sha256(token.as_bytes());
        document.push_str(&format!(
            "identity-providers:\n  \"{operator}\":\n    module: \"{operator}\"\n    settings:\n      \
             sha256: \"{digest}\"\n"
        ));
    }
    let deploy = busbar_kernel::config::deploy_from_yaml_str(
        &document,
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("the operator deployment parses");
    crate::root::test_plugins::plaintext_listeners(
        busbar_kernel::config::resolve(&deploy, &Default::default())
            .expect("the operator deployment resolves"),
    )
}

/// The generation an operator-credential reload test starts with, built as a boot builds it: over
/// the actual native Store admission and the boot's opened secret plan.
async fn booted_with(
    cfg: busbar_kernel::config::RootCfg,
    rules: &Arc<dyn busbar_kernel::appbuild::RootRules>,
) -> App {
    let (app, rotate, limits) = crate::root::real_store::build_app(
        cfg,
        Default::default(),
        None,
        Default::default(),
        Default::default(),
        (None, None),
        None,
        rules,
    )
    .await
    .expect("the boot builds");
    // The rate-card history is the process's: it binds to the first boot's Store once. A second
    // boot in the same test process (a simulated restart) keeps it, as units_admin's boots do.
    if !crate::root::kernel::ROOT_RATE_CARD.keeps_store() {
        limits.stage_boot();
        crate::root::kernel::ROOT_RATE_CARD
            .keep_in_store(
                app.governance
                    .as_ref()
                    .expect("the deployment configures governance")
                    .core_store_handle()
                    .expect("the configured Store exposes its rate-history slots"),
                123,
            )
            .expect("native rate history attaches");
        crate::root::kernel::ROOT_RATE_CARD
            .boot_in_store(None)
            .await
            .expect("the configured Store boots its rate history");
    }
    limits.keep().await.expect("the boot commits its limits");
    if let Some(rotate) = rotate {
        rotate.await;
    }
    // A boot settles its issuer once its planes have settled; this boot opens none. Until then the
    // issuer fails closed and the admin door admits no credential.
    crate::root::min3_boot::fixture::auth::settle_issuer(&app)
        .await
        .expect("the boot's issuer settles as serving settles it");
    app
}

/// A reload candidate built over the running generation `running`, as every rebuild (`POST
/// /config/reload`, `PUT /config/settings`, the plugin reload and rollback) builds it: over the
/// running generation's admitted Store and its carried secret plan. `Err` is the build's refusal.
async fn reloaded(
    cfg: busbar_kernel::config::RootCfg,
    running: &App,
    rules: &Arc<dyn busbar_kernel::appbuild::RootRules>,
) -> Result<App, String> {
    crate::root::real_store::build_app(
        cfg,
        Default::default(),
        None,
        Default::default(),
        Default::default(),
        (None, None),
        Some(running),
        rules,
    )
    .await
    .map(|(app, _rotate, _limits)| app)
}

/// A booted generation serving admin requests, and the owners of its opened auth instances (held
/// for as long as its admin chain verifies).
struct Serving {
    app: Arc<App>,
    _auth: crate::root::min3_boot::fixture::auth::AuthFixture,
    _serving: crate::root::min3_boot::fixture::ServingFixture,
}

/// The generation a boot under `cfg` serves admin requests with: [`booted_with`], then, as `main`
/// completes the boot, every configured `identity-providers` instance (the operator credential's
/// among them) opened as serving opens it, and the native admin chain installed over them
/// (`min3_admin_auth::install`). `deployment` builds the same configuration twice: once for the
/// boot and once for the opened instances.
async fn serving_with(
    deployment: impl Fn() -> busbar_kernel::config::RootCfg,
    rules: &Arc<dyn busbar_kernel::appbuild::RootRules>,
) -> Serving {
    let mut app = booted_with(deployment(), rules).await;
    let cfg = deployment();
    let (_admitted, serving) = crate::root::min3_boot::fixture::open(
        &cfg,
        &busbar_kernel::config::PluginsCfg::default(),
        Arc::clone(rules),
    )
    .await
    .expect("the deployment's images admit")
    .admit_serving()
    .await;
    let auth = serving
        .auth(&cfg, &app)
        .await
        .expect("every configured identity provider opens as serving opens it");
    let epoch = app
        .config_generation
        .load(std::sync::atomic::Ordering::Acquire);
    install(&mut app, Arc::clone(&auth.set), epoch).expect("the native admin chain installs");
    Serving {
        app: Arc::new(app),
        _auth: auth,
        _serving: serving,
    }
}

/// THE OPERATOR CREDENTIAL FOLLOWS A RELOAD (owner's rule Q4-RELOAD-CRED, 25 Nov 2026, replacing
/// the 18 Nov ruling that bound it at process start), the fixture of its tests: a reload whose
/// operator credential differs from the running one's (its settings digest changed, or one added
/// where start had none) is applied, its admin chain installed over the new definitions, and once
/// it goes live one `auth.operator.accepted` row per changed definition names it and the change,
/// revealing nothing of either credential. A reload that removes it is refused (j1). A reload that
/// leaves the binding byte-identical is applied as before and writes no such row.
struct OperatorReload {
    operator: &'static str,
    rules: Arc<dyn busbar_kernel::appbuild::RootRules>,
}

const TOKEN_A: &str = "operator-token-a";
const TOKEN_B: &str = "operator-token-b";

impl OperatorReload {
    /// The linked first-party operator bound through the production process-start binding, its
    /// image published as a native auth image (as the start stage's image prepare publishes it).
    fn new() -> Self {
        #[cfg(distribution_root)]
        crate::dist_root_install::install();
        let operator = crate::root::test_plugins::bind_operator();
        assert!(!operator.is_empty(), "the linked operator credential binds");
        // The start stage publishes every name an admitted auth image answers to: its key and
        // its canonical plugin name (`native_operator::auth_names_of`).
        let canonical = busbar_kernel_identity::operator::words().canonical;
        crate::root::native_operator::NATIVE.publish_auth_names(
            [operator, canonical]
                .into_iter()
                .filter(|name| !name.is_empty())
                .map(str::to_owned)
                .collect(),
        );
        Self {
            operator,
            rules: Arc::new(crate::root::door_steps::Rules::default()),
        }
    }

    fn deployment(&self, token: Option<&str>) -> busbar_kernel::config::RootCfg {
        operator_deployment(self.operator, token)
    }
}

fn no_credential_in(text: &str) {
    for token in [TOKEN_A, TOKEN_B] {
        let digest = crate::root::test_plugins::sha256(token.as_bytes());
        assert!(
            !text.contains(token) && !text.contains(&digest),
            "a credential is revealed: {text}"
        );
    }
}

fn held_refusals() -> Vec<String> {
    busbar_kernel::audit::auditlog::held_operator_rows()
        .into_iter()
        .filter(|row| row.starts_with("auth.operator.refused"))
        .collect()
}

/// The generation a reload under `deployment` publishes over `running`, serving admin requests:
/// the candidate built as every rebuild builds it ([`reloaded`]), then, as a reload's native
/// candidate is prepared (`prepare_native_candidate`), its configured `identity-providers`
/// instances opened fresh and the native admin chain installed over them (`install`). `Err` is the
/// build's refusal.
async fn reload_serving(
    deployment: impl Fn() -> busbar_kernel::config::RootCfg,
    running: &App,
    rules: &Arc<dyn busbar_kernel::appbuild::RootRules>,
) -> Result<Serving, String> {
    let mut app = reloaded(deployment(), running, rules).await?;
    let cfg = deployment();
    let (_admitted, serving) = crate::root::min3_boot::fixture::open(
        &cfg,
        &busbar_kernel::config::PluginsCfg::default(),
        Arc::clone(rules),
    )
    .await
    .expect("the deployment's images admit")
    .admit_serving()
    .await;
    let auth = serving
        .auth(&cfg, &app)
        .await
        .expect("every configured identity provider opens as a reload's candidate opens it");
    let epoch = app
        .config_generation
        .load(std::sync::atomic::Ordering::Acquire);
    install(&mut app, Arc::clone(&auth.set), epoch).expect("the native admin chain installs");
    Ok(Serving {
        app: Arc::new(app),
        _auth: auth,
        _serving: serving,
    })
}

/// The held `auth.operator.accepted` rows a reload wrote (`operator:reloaded/<definition>#<what>`);
/// the boot's own rows (`operator:accepted/...`) are not among them.
fn reload_rows() -> Vec<String> {
    busbar_kernel::audit::auditlog::held_operator_rows()
        .into_iter()
        .filter(|row| row.starts_with("auth.operator.accepted operator:reloaded/"))
        .collect()
}

/// Whether one admin read under `bearer` on `app` is admitted as the operator's.
async fn admits(app: &Arc<App>, bearer: &str) -> bool {
    operator_admitted(&admin_door(Arc::clone(app), Some(bearer)).await)
}

/// Q4-RELOAD-CRED (owner's rule, 25 Nov 2026; SECURITY-OWED cut row 3, D6 option (b)): a reload
/// that changes the operator admin credential is APPLIED: on the reloaded generation the admin
/// listener refuses the old credential's token and admits the new one, and exactly one
/// `auth.operator.accepted` row names the definition and the change, never either credential. A
/// reload that leaves it byte-identical applies as before and writes no such row.
#[tokio::test]
async fn a_reload_that_changes_the_operator_credential_applies_it_and_writes_one_operator_row() {
    let test = OperatorReload::new();
    let operator = test.operator;
    let rules = &test.rules;
    let before = serving_with(|| test.deployment(Some(TOKEN_A)), rules).await;
    assert!(
        admits(&before.app, TOKEN_A).await,
        "A is the operator at boot"
    );
    assert!(!admits(&before.app, TOKEN_B).await, "B is nobody at boot");
    assert!(reload_rows().is_empty(), "the boot writes no reload row");

    let same = reload_serving(|| test.deployment(Some(TOKEN_A)), &before.app, rules)
        .await
        .unwrap_or_else(|refusal| panic!("an unchanged operator credential reloads: {refusal}"));
    assert!(
        admits(&same.app, TOKEN_A).await,
        "an unchanged reload keeps A"
    );
    go_live(&before.app, &same.app).await;
    assert!(
        reload_rows().is_empty(),
        "a reload that does not change the operator credential writes no operator row: {:?}",
        reload_rows()
    );

    let after = reload_serving(|| test.deployment(Some(TOKEN_B)), &before.app, rules)
        .await
        .unwrap_or_else(|refusal| {
            panic!("a reload that changes the operator credential is applied: {refusal}")
        });
    let refused = admin_door(Arc::clone(&after.app), Some(TOKEN_A)).await;
    assert!(
        !busbar_kernel::auth::admin_door_admits(&refused, "GET", INFO),
        "the old credential is refused once the reload applied: {refused:?}"
    );
    assert!(
        admits(&after.app, TOKEN_B).await,
        "the reloaded credential admits its own token"
    );
    go_live(&before.app, &after.app).await;
    let rows = reload_rows();
    assert_eq!(
        rows,
        vec![format!(
            "auth.operator.accepted operator:reloaded/{operator}#changed"
        )],
        "exactly one operator row names the changed definition"
    );
    for row in &rows {
        no_credential_in(row);
    }
    assert!(
        held_refusals().is_empty(),
        "an applied reload writes no refusal row: {:?}",
        held_refusals()
    );
}

/// Publish `next` over `running` as a reload publishes it: a handle serving `running` swapped to
/// `next` (`AppHandle::swap`, the publication every rebuild's transaction ends in).
async fn go_live(running: &Arc<App>, next: &Arc<App>) {
    let handle = busbar_kernel::state::AppHandle::new(Arc::clone(running));
    handle.swap(Arc::clone(next)).await;
}

/// Q4-RELOAD-CRED c2 (2A-sec): the operator row of a reload that changes the credential is written
/// when the new configuration GOES LIVE, not when its candidate is built. A built candidate that is
/// never published writes nothing; publishing it writes its one row.
#[tokio::test]
async fn the_operator_reload_row_is_written_when_the_reload_goes_live_and_only_then() {
    let test = OperatorReload::new();
    let operator = test.operator;
    let rules = &test.rules;
    let before = serving_with(|| test.deployment(Some(TOKEN_A)), rules).await;
    let after = reload_serving(|| test.deployment(Some(TOKEN_B)), &before.app, rules)
        .await
        .unwrap_or_else(|refusal| panic!("the changed reload builds: {refusal}"));
    assert!(
        reload_rows().is_empty(),
        "a built, unpublished candidate writes no operator row: {:?}",
        reload_rows()
    );
    go_live(&before.app, &after.app).await;
    assert_eq!(
        reload_rows(),
        vec![format!(
            "auth.operator.accepted operator:reloaded/{operator}#changed"
        )],
        "publishing the reload writes its one operator row"
    );
}

/// A deployment with several operator credentials: each `(name, token)` is an `identity-providers`
/// definition backed by the operator module `module` (the same module may back several named
/// providers), with the digest of `token`, and all of them are the admin chain.
fn operators_deployment(module: &str, defs: &[(&str, &str)]) -> busbar_kernel::config::RootCfg {
    crate::root::linked::register_stores();
    let chain = defs
        .iter()
        .map(|(name, _)| format!("\"{name}\""))
        .collect::<Vec<_>>()
        .join(", ");
    let mut document = format!(
        "providers: {{}}\nstore:\n  module: memory\nauth:\n  chain: []\n  admin_auth: \
         [{chain}]\nidentity-providers:\n"
    );
    for (name, token) in defs {
        let digest = crate::root::test_plugins::sha256(token.as_bytes());
        document.push_str(&format!(
            "  \"{name}\":\n    module: \"{module}\"\n    settings:\n      sha256: \"{digest}\"\n"
        ));
    }
    let deploy = busbar_kernel::config::deploy_from_yaml_str(
        &document,
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("the several-operator deployment parses");
    crate::root::test_plugins::plaintext_listeners(
        busbar_kernel::config::resolve(&deploy, &Default::default())
            .expect("the several-operator deployment resolves"),
    )
}

/// Q4-RELOAD-CRED (a) (PM DECIDED-UNATTENDED Q4-ROW-PER-DEFINITION): as boot writes one
/// `auth.operator.accepted` row per operator definition, a reload that changes two of three
/// operator definitions writes exactly two rows once it goes live, each naming its own definition;
/// the unchanged one gets none.
#[tokio::test]
async fn a_reload_that_changes_two_operator_definitions_writes_one_row_per_changed_definition() {
    let test = OperatorReload::new();
    let module = test.operator;
    let rules = &test.rules;
    let booted = Arc::new(
        booted_with(
            operators_deployment(
                module,
                &[
                    ("op-one", TOKEN_A),
                    ("op-two", TOKEN_A),
                    ("op-three", TOKEN_A),
                ],
            ),
            rules,
        )
        .await,
    );
    let next = Arc::new(
        reloaded(
            operators_deployment(
                module,
                &[
                    ("op-one", TOKEN_B),
                    ("op-two", TOKEN_B),
                    ("op-three", TOKEN_A),
                ],
            ),
            &booted,
            rules,
        )
        .await
        .unwrap_or_else(|refusal| panic!("the reload applies: {refusal}")),
    );
    go_live(&booted, &next).await;
    let mut rows = reload_rows();
    rows.sort();
    assert_eq!(
        rows,
        vec![
            "auth.operator.accepted operator:reloaded/op-one#changed".to_owned(),
            "auth.operator.accepted operator:reloaded/op-two#changed".to_owned(),
        ],
        "one row per changed operator definition, none for the unchanged one"
    );
    for row in &rows {
        no_credential_in(row);
    }
}

/// Q4-RELOAD-CRED j1 (2A-sec): a reload that REMOVES the operator credential (the definition
/// deleted, or re-pointed away from the operator module) is refused as a whole, as a restart
/// finding: the refusal names the definition and that a restart is required, one
/// `auth.operator.refused` row names it, neither reveals the credential, the running generation
/// keeps admitting its credential, and no reload row is written. Adding and changing still apply.
#[tokio::test]
async fn a_reload_that_removes_the_operator_credential_is_refused_and_the_running_one_stays() {
    let test = OperatorReload::new();
    let operator = test.operator;
    let rules = &test.rules;
    let before = serving_with(|| test.deployment(Some(TOKEN_A)), rules).await;
    let refusal = match reloaded(test.deployment(None), &before.app, rules).await {
        Err(refusal) => refusal,
        Ok(_) => panic!("a reload that removes the operator credential must be refused"),
    };
    assert!(
        refusal.starts_with(&format!(
            "identity-providers.{operator} is the operator credential: this configuration removes \
             it, so the change was refused and nothing was changed"
        )),
        "{refusal}"
    );
    assert!(
        refusal.contains("Restart the process to remove the operator credential"),
        "{refusal}"
    );
    no_credential_in(&refusal);
    assert_eq!(
        held_refusals(),
        vec![format!(
            "auth.operator.refused operator:removed/{operator}#reload"
        )],
        "one refusal row names the removed definition"
    );
    assert!(
        admits(&before.app, TOKEN_A).await,
        "the running generation keeps admitting credential A"
    );
    assert!(
        reload_rows().is_empty(),
        "a refused reload writes no reload row: {:?}",
        reload_rows()
    );
}

/// Q4-RELOAD-CRED, the other change a reload may make to the operator credential: adding one where
/// the process started with none. It is applied (the admin listener judges by the reloaded
/// definition) and writes exactly one operator row naming the definition and `added`, never the
/// credential. (Removing it is refused: j1,
/// `a_reload_that_removes_the_operator_credential_is_refused_and_the_running_one_stays`.)
#[tokio::test]
async fn a_reload_that_adds_the_operator_credential_applies_it_and_writes_one_row() {
    let test = OperatorReload::new();
    let rules = &test.rules;
    let unset = serving_with(|| test.deployment(None), rules).await;
    assert!(
        !admits(&unset.app, TOKEN_B).await,
        "no operator credential at boot"
    );
    let added = reload_serving(|| test.deployment(Some(TOKEN_B)), &unset.app, rules)
        .await
        .unwrap_or_else(|refusal| panic!("a reload that adds the credential applies: {refusal}"));
    assert!(
        admits(&added.app, TOKEN_B).await,
        "the added credential admits"
    );
    go_live(&unset.app, &added.app).await;
    let rows = reload_rows();
    assert_eq!(rows.len(), 1, "one row for the added credential: {rows:?}");
    assert!(rows[0].ends_with("#added"), "{rows:?}");
    for row in &rows {
        no_credential_in(row);
    }
    assert!(
        held_refusals().is_empty(),
        "an applied reload writes no refusal row: {:?}",
        held_refusals()
    );
}

/// SECURITY-OWED `a_role_shadowing_the_operator_principal_is_refused` (ci/owed/cut-root): a role
/// binding named as the operator principal would let a data-plane credential be judged as the
/// operator. Validation refuses the deployment and names the binding. The deleted test reached
/// this through the old linked auth axis; the rule is the kernel's and is reached here over the
/// natively bound operator.
#[test]
fn a_role_named_as_the_operator_principal_is_refused_by_validation() {
    use busbar_kernel::config::{self, AuthCfg, AuthChainEntry, RoleBindingCfg};
    let fixture = OperatorReload::new();
    let mut cfg = fixture.deployment(None);
    let mut auth = AuthCfg::default_none();
    auth.chain = vec![AuthChainEntry::bare(config::KEYS_MODULE)];
    auth.role_bindings.insert(
        config::KEYS_MODULE.to_string(),
        std::iter::once((
            config::operator_principal_id().to_string(),
            RoleBindingCfg::default(),
        ))
        .collect(),
    );
    cfg.auth = Some(auth);
    let errs = busbar_kernel::config_validate::validate(&cfg)
        .expect_err("a role named as the operator principal is refused");
    assert!(
        errs.iter().any(|e| e.contains("role_bindings.keys")
            && e.contains(&format!("'{}'", config::operator_principal_id()))
            && e.contains("reserved")),
        "expected the reserved-role-name refusal; got: {errs:?}"
    );
}

/// SECURITY-OWED `an_unregistered_auth_module_is_refused_with_the_1_5_5_bytes` (ci/owed/cut-root):
/// an identity provider naming an auth module nothing answers, with the plugin subsystem off, is
/// refused before anything opens, in the words v1.5.5 printed (golden cell BOOT-133). The deleted
/// test reached the refusal with the old linked auth axis installed; here only the native
/// operator is bound, so the built-ins the refusal lists are the native ones. If they differ from
/// v1.5.5's this test is red and the difference is the owner's to accept or fix.
#[test]
fn an_unregistered_auth_module_is_refused_with_the_1_5_5_words_on_the_native_binding() {
    const GOLDEN: &str = include_str!(concat!(
        env!("BUSBAR_CORE_DIR"),
        "/../../testing/shadow-oracle/golden/1.5.5/cells/boot.refusal__BOOT-133__boot.json"
    ));
    use busbar_contract::json::JsonValueTrait as _;
    let cell: busbar_contract::json::Value =
        busbar_contract::json::parse_str(GOLDEN).expect("the golden cell parses");
    let golden = cell["effects"]["stderr"]
        .as_str()
        .expect("the cell records stderr")
        .lines()
        .find_map(|line| line.strip_prefix("[error] "))
        .expect("an [error] line")
        .to_string();

    let _native = OperatorReload::new();
    let mut providers = busbar_kernel::config::IdentityProviders::new();
    let definition: busbar_kernel::config::IdentityProviderCfg =
        busbar_contract::yaml::from_str("module: oidc").expect("a provider definition");
    providers.insert("oracle-oidc".to_string(), definition);
    let refused = busbar_kernel::preflight::plugins_preflight(
        None,
        None,
        &providers,
        &std::collections::HashMap::new(),
        &busbar_kernel::config::PluginsCfg::default(),
        &busbar_kernel::config::ExportCfg::default(),
    )
    .expect_err("an unregistered auth module is refused");
    assert_eq!(refused, golden);
}

/// The admin door `app` answers one `GET /api/v1/admin/info` presenting `bearer` (none: no
/// credential), judged as the admin listener judges a request: the original request's charged
/// snapshot handed to the generation's native admin chain (`admin_verdict_for`).
async fn admin_door(app: Arc<App>, bearer: Option<&str>) -> busbar_kernel::auth::AdminDoor {
    use busbar_kernel::inbound::request_snapshot::{ChargedRequestSnapshot, SnapshotInput};
    use busbar_kernel::limits::process_admission::{AdmissionClass, ProcessAdmission};
    let value = bearer.map(|token| format!("Bearer {token}"));
    let mut headers = axum::http::HeaderMap::new();
    if let Some(value) = &value {
        headers.insert(
            axum::http::header::AUTHORIZATION,
            axum::http::HeaderValue::from_str(value).expect("a header value"),
        );
    }
    let process = ProcessAdmission::new(2);
    let lease = process
        .try_enter(AdmissionClass::Operator)
        .expect("an operator admission");
    let request = ChargedRequestSnapshot::capture(
        SnapshotInput {
            method: "GET",
            path: INFO,
            query: "",
            query_present: false,
            authority: "",
            headers: value
                .iter()
                .map(|value| ("authorization", value.as_bytes())),
            peer: "",
            tls_peer_cert: &[],
            body: b"",
            now_s: busbar_kernel::store::now(),
        },
        &lease,
    )
    .expect("the request snapshot");
    let id = busbar_kernel::state::InvocationId::from_request_id(
        std::num::NonZeroU64::new(app.next_request_id()).expect("a request id"),
    );
    let invocation = busbar_kernel::auth::native_admin::Invocation {
        handle: Arc::new(busbar_kernel::state::AppHandle::new(Arc::clone(&app))),
        selected: app,
        id,
        cx: busbar_kernel::auth::admin_call_context(id),
        request,
    };
    busbar_kernel::auth::admin_verdict_for(invocation, &headers)
        .await
        .door
}

const INFO: &str = "/api/v1/admin/info";

/// Whether `door` admits the admin read, and earns the operator's full scope.
fn operator_admitted(door: &busbar_kernel::auth::AdminDoor) -> bool {
    matches!(door, busbar_kernel::auth::AdminDoor::Identified(_, grants)
        if grants.allows(busbar_contract::authz::Scope::Full))
        && busbar_kernel::auth::admin_door_admits(door, "GET", INFO)
}

/// PROOF-093-D:139 (cut-root/TESTS.tsv:36, SECURITY; LEDGER S-C2, P094 flip): an admin token is
/// admitted only under the operator credential in force. The reload half (a reload that changes
/// it applies it: the old credential is refused, the new admitted, one operator row) is
/// `a_reload_that_changes_the_operator_credential_applies_it_and_writes_one_operator_row`; this is
/// the restart half: a token minted under credential A, admitted before the restart, is refused by
/// the generation a restart under credential B builds, which admits B's token.
#[tokio::test]
async fn admin_token_secret_ref_re_resolves_on_apply() {
    let test = OperatorReload::new();
    let rules = &test.rules;
    let before = serving_with(|| test.deployment(Some(TOKEN_A)), rules).await;
    let before = &before.app;
    let admitted = admin_door(Arc::clone(before), Some(TOKEN_A)).await;
    assert!(
        operator_admitted(&admitted),
        "credential A's token is the operator before the restart: {admitted:?}"
    );
    assert!(
        !busbar_kernel::auth::admin_door_admits(
            &admin_door(Arc::clone(before), Some(TOKEN_B)).await,
            "GET",
            INFO
        ),
        "credential B's token is nobody before the restart"
    );

    // The restart: a fresh boot under the changed credential, no running generation carried over.
    let after = serving_with(|| test.deployment(Some(TOKEN_B)), rules).await;
    let refused = admin_door(Arc::clone(&after.app), Some(TOKEN_A)).await;
    assert!(
        !busbar_kernel::auth::admin_door_admits(&refused, "GET", INFO),
        "the pre-restart token is refused after the restart: {refused:?}"
    );
    let admitted = admin_door(Arc::clone(&after.app), Some(TOKEN_B)).await;
    assert!(
        operator_admitted(&admitted),
        "the restart's credential admits its own token: {admitted:?}"
    );
}

/// docs/migration-1.6.md (operator credential): the first 1.6.0 boot replaces the 1.5.5 admin token with a
/// one-way SHA-256 digest and "clients keep using the plaintext token". The digest is what the upgrade's own
/// resolution of a 1.5.5 `token:` reference produces (`Operator::of_process`), written as `settings.sha256`;
/// the booted admin door admits the plaintext token against that stored digest and refuses a wrong one.
#[tokio::test]
async fn the_plaintext_1_5_5_admin_token_is_admitted_against_the_migrated_digest() {
    const VARIABLE: &str = "BUSBAR_TEST_MIGRATED_ADMIN_TOKEN";
    std::env::set_var(VARIABLE, TOKEN_A);
    let test = OperatorReload::new();
    let reference: busbar_contract::yaml::Value =
        busbar_contract::yaml::from_str(&format!("{{env: {VARIABLE}}}")).expect("a reference");
    let digest = (busbar_migrate::Operator::of_process().digest)(&reference)
        .expect("the upgrade resolves the 1.5.5 token reference");
    assert_eq!(digest.len(), 64);
    assert!(
        !digest.contains(TOKEN_A),
        "the stored digest is one-way, not the token"
    );
    let document = format!(
        "providers: {{}}\nstore:\n  module: memory\nauth:\n  chain: []\n  admin_auth: \
         [\"{op}\"]\nidentity-providers:\n  \"{op}\":\n    module: \"{op}\"\n    settings:\n      \
         sha256: \"{digest}\"\n",
        op = test.operator
    );
    let deployment = || {
        crate::root::linked::register_stores();
        let deploy = busbar_kernel::config::deploy_from_yaml_str(
            &document,
            &crate::root::boot::axis_test_grammar(),
        )
        .expect("the migrated deployment parses");
        crate::root::test_plugins::plaintext_listeners(
            busbar_kernel::config::resolve(&deploy, &Default::default())
                .expect("the migrated deployment resolves"),
        )
    };
    let serving = serving_with(deployment, &test.rules).await;
    let admitted = admin_door(Arc::clone(&serving.app), Some(TOKEN_A)).await;
    assert!(
        operator_admitted(&admitted),
        "the plaintext token is the operator against the stored digest: {admitted:?}"
    );
    assert!(
        !busbar_kernel::auth::admin_door_admits(
            &admin_door(Arc::clone(&serving.app), Some(TOKEN_B)).await,
            "GET",
            INFO
        ),
        "a wrong token is refused"
    );
    assert!(
        !busbar_kernel::auth::admin_door_admits(
            &admin_door(Arc::clone(&serving.app), Some(&digest)).await,
            "GET",
            INFO
        ),
        "the digest itself is not a credential"
    );
}

/// A deployment whose operator credential is the provider `provider`, defined with `module:
/// module` and the digest of [`TOKEN_A`], and which is the whole admin chain.
fn renamed_operator_deployment(provider: &str, module: &str) -> busbar_kernel::config::RootCfg {
    crate::root::linked::register_stores();
    let digest = crate::root::test_plugins::sha256(TOKEN_A.as_bytes());
    let document = format!(
        "providers: {{}}\nstore:\n  module: memory\nauth:\n  chain: []\n  \
         admin_auth: [\"{provider}\"]\nidentity-providers:\n  \"{provider}\":\n    module: \
         \"{module}\"\n    settings:\n      sha256: \"{digest}\"\n"
    );
    let deploy = busbar_kernel::config::deploy_from_yaml_str(
        &document,
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("the renamed operator deployment parses");
    crate::root::test_plugins::plaintext_listeners(
        busbar_kernel::config::resolve(&deploy, &Default::default())
            .expect("the renamed operator deployment resolves"),
    )
}

/// v1.5.5 docs/configuration.md (`identity-providers.<name>.module`): "The SAME module may back
/// SEVERAL named providers ... the NAME is the instance", and `token` is meaningful "on a provider
/// whose `module` is the built-in `admin-tokens`". A provider under another name backed by the
/// operator module is the operator credential: it boots, the operator's token earns full admin
/// scope through it, and a wrong token is refused.
async fn renamed_provider_is_the_operator_credential(module: &str) {
    let test = OperatorReload::new();
    let serving = serving_with(|| renamed_operator_deployment("ops", module), &test.rules).await;
    let app = &serving.app;
    assert!(
        app.admin_modules.operator.is("ops"),
        "{module}: the renamed provider is the operator credential"
    );
    let door = admin_door(Arc::clone(app), Some(TOKEN_A)).await;
    assert!(
        operator_admitted(&door),
        "{module}: the operator token earns full scope through the renamed provider: {door:?}"
    );
    for wrong in [Some(TOKEN_B), None] {
        let door = admin_door(Arc::clone(app), wrong).await;
        assert!(
            !busbar_kernel::auth::admin_door_admits(&door, "GET", INFO),
            "{module}: {wrong:?} is refused: {door:?}"
        );
    }
}

/// PROOF-093-D:142 (cut-root/TESTS.tsv:39, SECURITY; P094 ruling: restore what 1.5.5 documents).
#[tokio::test]
async fn a_renamed_provider_backed_by_the_operator_module_is_the_operator_credential() {
    OperatorReload::new();
    renamed_provider_is_the_operator_credential(busbar_kernel::config::operator_provider()).await;
}

/// PROOF-093-D:143 (cut-root/TESTS.tsv:40, SECURITY): as D:142, the provider's `module:` naming the
/// operator row by its canonical plugin name.
#[tokio::test]
async fn the_operator_module_named_by_its_canonical_name_is_the_operator_credential() {
    OperatorReload::new();
    let words = busbar_kernel_identity::operator::words();
    assert!(
        !words.canonical.is_empty() && words.canonical != words.provider,
        "the operator row's canonical name is not its key: {words:?}"
    );
    renamed_provider_is_the_operator_credential(words.canonical).await;
}

/// A non-operator native admin module: identifies `client-<id>` (group `reader`) for exactly the
/// bearer `cred-<id>`, and answers not-mine to anything else.
struct Module(u64);

impl busbar_ports::auth::AuthPort for Module {
    fn facts(&self) -> u64 {
        0
    }
    fn cred_headers(&self) -> &[Box<str>] {
        &[]
    }
    fn issued_kind(&self) -> Option<&str> {
        None
    }
    fn verify<'a>(
        &'a self,
        _: busbar_ports::CallCx,
        req: &busbar_ports::auth::AuthIn<'_>,
        _: Option<&[u8]>,
    ) -> busbar_ports::auth::Verify<'a> {
        use busbar_plugin_sdk::records::{tag, Records, Reply, U64Rec, Writer};
        use busbar_ports::auth::{decode_verify_ok, Verify, VerifyAnswer, VerifyOk};
        let mine = format!("Bearer cred-{}", self.0);
        let presented = req.headers.iter().any(|pair| {
            pair.name.get().eq_ignore_ascii_case("authorization")
                && pair.value.get() == mine.as_bytes()
        });
        if !presented {
            return Verify::Done(Ok(VerifyAnswer::NotMine));
        }
        let mut records = Reply::new();
        records
            .put_text(tag::ID_SUBJECT, &format!("client-{}", self.0))
            .unwrap();
        records.put_text(tag::ID_GROUP, "reader").unwrap();
        records
            .put_pod_tail(
                busbar_plugin_sdk::auth::tag::REPLAY,
                &U64Rec { value: 60 },
                b"nonce",
            )
            .unwrap();
        let Ok(VerifyOk::Identity(identity)) = decode_verify_ok(Records::new(records.as_bytes()))
        else {
            panic!("an identity record")
        };
        Verify::Done(Ok(VerifyAnswer::Identity(identity)))
    }
    fn login<'a>(
        &'a self,
        _: busbar_ports::CallCx,
        _: busbar_ports::auth::LoginIn<'a>,
    ) -> busbar_plugin_sdk::host_side::caller::BoxFut<
        'a,
        Result<busbar_ports::auth::LoginAnswer, busbar_ports::PortError>,
    > {
        Box::pin(async { Err(not_declared()) })
    }
    fn outbound<'a>(
        &'a self,
        _: busbar_ports::CallCx,
        _: &'a busbar_ports::auth::UpstreamIn<'a>,
    ) -> busbar_plugin_sdk::host_side::caller::BoxFut<
        'a,
        Result<busbar_ports::auth::OutboundAnswer, busbar_ports::PortError>,
    > {
        Box::pin(async { Err(not_declared()) })
    }
    fn refresh<'a>(
        &'a self,
        _: busbar_ports::CallCx,
    ) -> busbar_plugin_sdk::host_side::caller::BoxFut<
        'a,
        Result<Option<u32>, busbar_ports::PortError>,
    > {
        Box::pin(async { Err(not_declared()) })
    }
    fn serve<'a>(
        &'a self,
        _: busbar_ports::CallCx,
        _: &'a busbar_ports::auth::ServeIn<'a>,
    ) -> busbar_plugin_sdk::host_side::caller::BoxFut<
        'a,
        Result<busbar_ports::auth::ServeOut, busbar_ports::PortError>,
    > {
        Box::pin(async { Err(not_declared()) })
    }
}

fn not_declared() -> busbar_ports::PortError {
    busbar_ports::PortError::Call(busbar_plugin_sdk::fail::CallError::NotDeclared)
}

/// Owners no admin door verdict reaches: the swap test never completes a claim or looks up an
/// issued credential.
struct Unreached;

impl busbar_kernel::issued::IssuedCredentials for Unreached {
    fn lookup<'a>(
        &'a self,
        _: u64,
        _: &'a str,
        _: &'a str,
    ) -> busbar_plugin_sdk::host_side::caller::BoxFut<'a, busbar_contract::secure::SecureVec> {
        panic!("an identity answer performs no issued lookup")
    }
}

impl busbar_kernel::plane_grants::ReplayGuard for Unreached {
    fn claim<'a>(
        &'a self,
        _: &'a busbar_plugin_sdk::host_side::caller::Caller<'_>,
        _: &'a [u8],
        _: u64,
    ) -> busbar_plugin_sdk::host_side::caller::BoxFut<
        'a,
        Result<bool, busbar_kernel::plugin_records::RecordsDenied>,
    > {
        panic!("the door verdict claims no replay")
    }
    fn claim_until<'a>(
        &'a self,
        _: &'a busbar_plugin_sdk::host_side::caller::Caller<'_>,
        _: &'a [u8],
        _: u64,
    ) -> busbar_plugin_sdk::host_side::caller::BoxFut<
        'a,
        Result<bool, busbar_kernel::plugin_records::RecordsDenied>,
    > {
        panic!("the door verdict claims no replay")
    }
}

/// The candidate a reload publishes over `base`: its admin chain is the non-operator modules
/// `ids` (`provider-<id>`, each granting its `reader` role full admin scope), installed by the
/// same `install` every candidate runs before it is published.
async fn swapped_chain(base: &App, ids: &[u64]) -> Arc<App> {
    let ports = ids
        .iter()
        .map(|&id| {
            (
                id,
                Arc::new(Module(id)) as Arc<dyn busbar_ports::auth::AuthPort>,
            )
        })
        .collect();
    let cache = Arc::new(busbar_kernel::auth::verdicts::Verdicts::new(
        busbar_kernel::auth::verdicts::VerdictPolicy::DEFAULT,
    ));
    swapped_chain_over(base, ports, cache).await
}

/// [`swapped_chain`] over the given ports and the verdict cache the candidate's owners hold.
async fn swapped_chain_over(
    base: &App,
    ports: Vec<(u64, Arc<dyn busbar_ports::auth::AuthPort>)>,
    cache: Arc<busbar_kernel::auth::verdicts::Verdicts>,
) -> Arc<App> {
    use busbar_kernel::auth::native_chain::{AuthOwners, OpenedAuth};
    let ids: Vec<u64> = ports.iter().map(|(id, _)| *id).collect();
    let mut app = base.clone();
    app.admin_chain = ids.iter().map(|id| format!("provider-{id}")).collect();
    for name in app.admin_chain.clone() {
        app.auth_scope_caps.insert(name.clone(), "full".into());
        app.role_bindings_mut().insert(
            name.clone(),
            BTreeMap::from([(
                "reader".into(),
                busbar_kernel::config::RoleBindingCfg {
                    group: None,
                    admin_scope: Some("full".into()),
                    verbs: None,
                    plane_grants: Default::default(),
                    caller_credential_sets: Vec::new(),
                },
            )]),
        );
    }
    let opened = ports
        .into_iter()
        .map(|(id, port)| OpenedAuth {
            who: busbar_kernel::plane_driver::port_intents::Namespace {
                plugin: "admin-module".into(),
                name: format!("provider-{id}").into(),
                instance: id,
                slot: 4,
            },
            port,
            methods: busbar_plugin_sdk::auth::M_VERIFY,
            out_of_process: false,
            limits: busbar_plugin_sdk::host_side::caller::InstanceLimits::default(),
        })
        .collect();
    let (_directory, holds, _refresh) = busbar_kernel::directory::KernelDirectory::prepare(
        crate::root::real_store::core().await,
        Arc::new(busbar_kernel::directory::LogEvents),
        Vec::new(),
    )
    .await
    .expect("the directory prepares");
    let set = super::AuthSet::new(
        opened,
        &holds,
        AuthOwners {
            issued: Arc::new(Unreached),
            replay: Arc::new(Unreached),
            cache,
        },
        std::time::Duration::from_secs(30),
    )
    .expect("the candidate's auth set");
    let epoch = app
        .config_generation
        .load(std::sync::atomic::Ordering::Acquire);
    install(&mut app, Arc::new(set), epoch).expect("the swapped admin chain installs");
    Arc::new(app)
}

/// PROOF-093-D:148 (cut-root/TESTS.tsv:45, SECURITY): after a reload swaps the admin chain
/// (non-operator modules), the next admin request on the same handle is judged by the new chain:
/// a removed module's credential is refused, a kept one still admits, and an empty chain admits no
/// one. Each request is judged on the generation the handle holds when it arrives (`load`), as
/// the admin listener selects it.
#[tokio::test]
async fn a_swapped_admin_chain_is_the_loops_next_door() {
    let test = OperatorReload::new();
    let base = booted_with(test.deployment(None), &test.rules).await;
    let handle = busbar_kernel::state::AppHandle::new(swapped_chain(&base, &[41, 42]).await);
    let ask = |bearer: Option<&'static str>| {
        let selected = handle.load();
        async move {
            busbar_kernel::auth::admin_door_admits(&admin_door(selected, bearer).await, "GET", INFO)
        }
    };
    assert!(ask(Some("cred-41")).await, "module 41 admits its caller");
    assert!(ask(Some("cred-42")).await, "module 42 admits its caller");
    assert!(!ask(None).await, "no credential admits no one");

    handle.swap(swapped_chain(&base, &[41]).await).await;
    assert!(
        !ask(Some("cred-42")).await,
        "the removed module's credential is refused by the next request"
    );
    assert!(ask(Some("cred-41")).await, "the kept module still admits");

    handle.swap(swapped_chain(&base, &[]).await).await;
    for bearer in [None, Some("cred-41"), Some("cred-42")] {
        assert!(
            !ask(bearer).await,
            "the swapped-in empty chain admits no one ({bearer:?})"
        );
    }
}

/// A cacheable admin module (rule 1: it declares a credential header and needs no body): identifies
/// `client-<id>` (group `reader`) for exactly the bearer `cred-<id>`, states no replay, and counts
/// the verifies it is actually asked for.
struct CachedModule {
    id: u64,
    headers: [Box<str>; 1],
    verifies: Arc<std::sync::atomic::AtomicUsize>,
}

impl CachedModule {
    fn new(id: u64, verifies: Arc<std::sync::atomic::AtomicUsize>) -> Self {
        Self {
            id,
            headers: ["authorization".into()],
            verifies,
        }
    }
}

impl busbar_ports::auth::AuthPort for CachedModule {
    fn facts(&self) -> u64 {
        0
    }
    fn cred_headers(&self) -> &[Box<str>] {
        &self.headers
    }
    fn issued_kind(&self) -> Option<&str> {
        None
    }
    fn verify<'a>(
        &'a self,
        _: busbar_ports::CallCx,
        req: &busbar_ports::auth::AuthIn<'_>,
        _: Option<&[u8]>,
    ) -> busbar_ports::auth::Verify<'a> {
        use busbar_plugin_sdk::records::{tag, Records, Reply, Writer};
        use busbar_ports::auth::{decode_verify_ok, Verify, VerifyAnswer, VerifyOk};
        self.verifies
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mine = format!("Bearer cred-{}", self.id);
        let presented = req.headers.iter().any(|pair| {
            pair.name.get().eq_ignore_ascii_case("authorization")
                && pair.value.get() == mine.as_bytes()
        });
        if !presented {
            return Verify::Done(Ok(VerifyAnswer::NotMine));
        }
        let mut records = Reply::new();
        records
            .put_text(tag::ID_SUBJECT, &format!("client-{}", self.id))
            .unwrap();
        records.put_text(tag::ID_GROUP, "reader").unwrap();
        let Ok(VerifyOk::Identity(identity)) = decode_verify_ok(Records::new(records.as_bytes()))
        else {
            panic!("an identity record")
        };
        Verify::Done(Ok(VerifyAnswer::Identity(identity)))
    }
    fn login<'a>(
        &'a self,
        _: busbar_ports::CallCx,
        _: busbar_ports::auth::LoginIn<'a>,
    ) -> busbar_plugin_sdk::host_side::caller::BoxFut<
        'a,
        Result<busbar_ports::auth::LoginAnswer, busbar_ports::PortError>,
    > {
        Box::pin(async { Err(not_declared()) })
    }
    fn outbound<'a>(
        &'a self,
        _: busbar_ports::CallCx,
        _: &'a busbar_ports::auth::UpstreamIn<'a>,
    ) -> busbar_plugin_sdk::host_side::caller::BoxFut<
        'a,
        Result<busbar_ports::auth::OutboundAnswer, busbar_ports::PortError>,
    > {
        Box::pin(async { Err(not_declared()) })
    }
    fn refresh<'a>(
        &'a self,
        _: busbar_ports::CallCx,
    ) -> busbar_plugin_sdk::host_side::caller::BoxFut<
        'a,
        Result<Option<u32>, busbar_ports::PortError>,
    > {
        Box::pin(async { Err(not_declared()) })
    }
    fn serve<'a>(
        &'a self,
        _: busbar_ports::CallCx,
        _: &'a busbar_ports::auth::ServeIn<'a>,
    ) -> busbar_plugin_sdk::host_side::caller::BoxFut<
        'a,
        Result<busbar_ports::auth::ServeOut, busbar_ports::PortError>,
    > {
        Box::pin(async { Err(not_declared()) })
    }
}

/// C-VERDICT-CACHE (e), the reconfigure and close arms: the verdict cache is one serving
/// generation's (`AuthOwners.cache`). A booted gateway's cache fills on a verified credential and
/// answers the next request without the plugin; a reload's candidate has its own cache, empty, so
/// the credential is verified afresh by the new generation and the old generation's entries are
/// not carried; and when the old generation is closed (every holder dropped) its cache is freed.
#[tokio::test]
async fn a_reload_and_a_close_leave_no_verdict_cache_entries_behind() {
    use busbar_kernel::auth::verdicts::{VerdictPolicy, Verdicts};
    use std::sync::atomic::{AtomicUsize, Ordering};
    const INSTANCE: u64 = 51;
    let test = OperatorReload::new();
    let base = booted_with(test.deployment(None), &test.rules).await;
    let generation = |verifies: &Arc<AtomicUsize>, cache: &Arc<Verdicts>| {
        let port: Arc<dyn busbar_ports::auth::AuthPort> =
            Arc::new(CachedModule::new(INSTANCE, Arc::clone(verifies)));
        swapped_chain_over(&base, vec![(INSTANCE, port)], Arc::clone(cache))
    };

    let first_verifies = Arc::new(AtomicUsize::new(0));
    let first_cache = Arc::new(Verdicts::new(VerdictPolicy::DEFAULT));
    let first = generation(&first_verifies, &first_cache).await;
    for _ in 0..2 {
        assert!(
            busbar_kernel::auth::admin_door_admits(
                &admin_door(Arc::clone(&first), Some("cred-51")).await,
                "GET",
                INFO
            ),
            "the booted generation admits the credential"
        );
    }
    assert_eq!(
        first_verifies.load(Ordering::Relaxed),
        1,
        "the second request is answered from the cache"
    );
    assert_eq!(first_cache.keys(INSTANCE), 1, "the identity is cached");

    // Reconfigure: the candidate's owners hold a cache of their own.
    let second_verifies = Arc::new(AtomicUsize::new(0));
    let second_cache = Arc::new(Verdicts::new(VerdictPolicy::DEFAULT));
    let second = generation(&second_verifies, &second_cache).await;
    assert_eq!(
        second_cache.keys(INSTANCE),
        0,
        "a reloaded generation starts with no entries"
    );
    assert!(busbar_kernel::auth::admin_door_admits(
        &admin_door(Arc::clone(&second), Some("cred-51")).await,
        "GET",
        INFO
    ));
    assert_eq!(
        second_verifies.load(Ordering::Relaxed),
        1,
        "the reloaded generation verifies afresh"
    );
    assert_eq!(second_cache.keys(INSTANCE), 1);

    // Close: the old generation's cache is freed with its last holder.
    let weak = Arc::downgrade(&first_cache);
    drop(first_cache);
    assert!(
        weak.upgrade().is_some(),
        "the open generation keeps its cache"
    );
    drop(first);
    assert!(
        weak.upgrade().is_none(),
        "a closed generation's verdict cache is freed with it"
    );
}

/// A4 design 3: a responder image (D_RESPONDER = OPTIONS). It never identifies: every head is NOT_MINE here.
struct Responder;

impl busbar_ports::auth::AuthPort for Responder {
    fn facts(&self) -> u64 {
        0
    }
    fn cred_headers(&self) -> &[Box<str>] {
        &[]
    }
    fn issued_kind(&self) -> Option<&str> {
        None
    }
    fn responder(&self) -> Option<u32> {
        Some(busbar_contract::route::METHOD_OPTIONS)
    }
    fn verify<'a>(
        &'a self,
        _: busbar_ports::CallCx,
        _: &busbar_ports::auth::AuthIn<'_>,
        _: Option<&[u8]>,
    ) -> busbar_ports::auth::Verify<'a> {
        busbar_ports::auth::Verify::Done(Ok(busbar_ports::auth::VerifyAnswer::NotMine))
    }
    fn login<'a>(
        &'a self,
        _: busbar_ports::CallCx,
        _: busbar_ports::auth::LoginIn<'a>,
    ) -> busbar_plugin_sdk::host_side::caller::BoxFut<
        'a,
        Result<busbar_ports::auth::LoginAnswer, busbar_ports::PortError>,
    > {
        Box::pin(async { Err(not_declared()) })
    }
    fn outbound<'a>(
        &'a self,
        _: busbar_ports::CallCx,
        _: &'a busbar_ports::auth::UpstreamIn<'a>,
    ) -> busbar_plugin_sdk::host_side::caller::BoxFut<
        'a,
        Result<busbar_ports::auth::OutboundAnswer, busbar_ports::PortError>,
    > {
        Box::pin(async { Err(not_declared()) })
    }
    fn refresh<'a>(
        &'a self,
        _: busbar_ports::CallCx,
    ) -> busbar_plugin_sdk::host_side::caller::BoxFut<
        'a,
        Result<Option<u32>, busbar_ports::PortError>,
    > {
        Box::pin(async { Err(not_declared()) })
    }
    fn serve<'a>(
        &'a self,
        _: busbar_ports::CallCx,
        _: &'a busbar_ports::auth::ServeIn<'a>,
    ) -> busbar_plugin_sdk::host_side::caller::BoxFut<
        'a,
        Result<busbar_ports::auth::ServeOut, busbar_ports::PortError>,
    > {
        Box::pin(async { Err(not_declared()) })
    }
}

/// The opened responder's name in [`installed_with_responder`].
const RESPONDER: &str = "cors";

/// `install` over `base` with one opened responder ([`RESPONDER`]) beside whatever `base` opened, after
/// `configure` edits the candidate: what the candidate's publication would answer.
async fn installed_with_responder(
    base: &App,
    configure: impl FnOnce(&mut App),
) -> Result<(), String> {
    use busbar_kernel::auth::native_chain::{AuthOwners, OpenedAuth};
    let mut app = base.clone();
    configure(&mut app);
    let opened = vec![OpenedAuth {
        who: busbar_kernel::plane_driver::port_intents::Namespace {
            plugin: "auth-cors".into(),
            name: RESPONDER.into(),
            instance: 51,
            slot: 4,
        },
        port: Arc::new(Responder) as Arc<dyn busbar_ports::auth::AuthPort>,
        methods: busbar_plugin_sdk::auth::M_VERIFY,
        out_of_process: false,
        limits: busbar_plugin_sdk::host_side::caller::InstanceLimits::default(),
    }];
    let (_directory, holds, _refresh) = busbar_kernel::directory::KernelDirectory::prepare(
        crate::root::real_store::core().await,
        Arc::new(busbar_kernel::directory::LogEvents),
        Vec::new(),
    )
    .await
    .expect("the directory prepares");
    let set = super::AuthSet::new(
        opened,
        &holds,
        AuthOwners {
            issued: Arc::new(Unreached),
            replay: Arc::new(Unreached),
            cache: Arc::new(busbar_kernel::auth::verdicts::Verdicts::new(
                busbar_kernel::auth::verdicts::VerdictPolicy::DEFAULT,
            )),
        },
        std::time::Duration::from_secs(30),
    )
    .expect("the candidate's auth set");
    let epoch = app
        .config_generation
        .load(std::sync::atomic::Ordering::Acquire);
    install(&mut app, Arc::new(set), epoch)
}

/// The boot refusal `refused` names the responder, the setting and the registered code `code`.
fn refused_for_the_responder(refused: Result<(), String>, code: &str, setting: &str) {
    let text = refused.expect_err("a responder holding admin authority refuses the candidate");
    assert!(
        text.contains(code) && text.contains(setting) && text.contains(RESPONDER),
        "the refusal names {code}, `{setting}` and the responder: {text}"
    );
}

/// A4 design 3: a responder answers response fields and never identifies, so the admin chain cannot hold one.
#[tokio::test]
async fn a_responder_named_in_admin_auth_is_refused() {
    let test = OperatorReload::new();
    let base = booted_with(test.deployment(None), &test.rules).await;
    let refused = installed_with_responder(&base, |app| {
        app.admin_chain = vec![RESPONDER.to_owned()];
    })
    .await;
    refused_for_the_responder(refused, "BUSBAR-3115", "auth.admin_auth");
}

/// A4 design 3: a binding under a responder would grant to principals it never identifies: refused.
#[tokio::test]
async fn a_responder_bound_in_role_bindings_is_refused() {
    let test = OperatorReload::new();
    let base = booted_with(test.deployment(None), &test.rules).await;
    let refused = installed_with_responder(&base, |app| {
        app.role_bindings_mut().insert(
            RESPONDER.to_owned(),
            BTreeMap::from([(
                "browser".into(),
                busbar_kernel::config::RoleBindingCfg {
                    group: None,
                    admin_scope: Some("read-only".into()),
                    verbs: None,
                    plane_grants: Default::default(),
                    caller_credential_sets: Vec::new(),
                },
            )]),
        );
    })
    .await;
    refused_for_the_responder(refused, "BUSBAR-3114", "auth.role_bindings");
}

/// A4 design 3: an admin ceiling on a responder caps an authority it can never hold: refused.
#[tokio::test]
async fn a_responder_with_max_admin_scope_is_refused() {
    let test = OperatorReload::new();
    let base = booted_with(test.deployment(None), &test.rules).await;
    let refused = installed_with_responder(&base, |app| {
        let definition: busbar_kernel::config::IdentityProviderCfg =
            busbar_contract::yaml::from_str("module: cors\nmax_admin_scope: read-only")
                .expect("a provider definition");
        app.identity_providers
            .insert(RESPONDER.to_owned(), definition);
    })
    .await;
    refused_for_the_responder(refused, "BUSBAR-3113", "max_admin_scope");
}

/// A responder in the data chain alone holds no admin authority: the candidate installs, and the admin door
/// keeps no position for it (it is never a chain `PUT /admin-auth` may name).
#[tokio::test]
async fn a_responder_without_admin_authority_installs() {
    let test = OperatorReload::new();
    let base = booted_with(test.deployment(None), &test.rules).await;
    let definition: busbar_kernel::config::IdentityProviderCfg =
        busbar_contract::yaml::from_str("module: cors").expect("a provider definition");
    installed_with_responder(&base, |app| {
        app.identity_providers
            .insert(RESPONDER.to_owned(), definition);
    })
    .await
    .expect("a responder with no admin authority installs");
}
