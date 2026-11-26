// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The root's fixture plugins: the shared `test_plugins.rs` (which the distribution's own test crates also
//! include, so it names nothing inside this binary) plus the fixtures that open the application Store through
//! the composition root (`root::min3_boot`, `root::door_steps`, `root::auth_bindings`) or read the binary's
//! linked table (`crate::LINKED`). Those exist only in this crate's unit tests.

pub(crate) use crate::test_common::plugins::*;

use busbar_plugin_loader::sign::sha256_hex;
use std::path::Path;

/// Creation provenance owned only by the provisioner of a new fixture database.
/// May cross construction stages, but must be initialized before any serving starts.
pub(crate) struct FreshApplicationStore {
    opened: std::sync::Arc<busbar_kernel::persistence::facade::CoreStore>,
    rules: std::sync::Arc<dyn busbar_kernel::appbuild::RootRules>,
    /// The image and secret owners of the one `fixture::open` this Store came from.
    owners: std::sync::Arc<crate::root::min3_boot::fixture::Owners>,
    evidence_sha256: String,
    store_sha256: String,
}

impl FreshApplicationStore {
    pub(crate) fn rules(&self) -> std::sync::Arc<dyn busbar_kernel::appbuild::RootRules> {
        self.rules.clone()
    }

    pub fn opened(&self) -> std::sync::Arc<busbar_kernel::persistence::facade::CoreStore> {
        self.opened.clone()
    }

    /// Serving over this same admitted Store and the owners of its one open: a fixture that
    /// opens the configured auth instances as serving opens them uses this, never a second open
    /// of the Store its app holds (that startup never admits while this writer is live).
    pub(crate) fn serving(&self) -> crate::root::min3_boot::fixture::ServingFixture {
        crate::root::min3_boot::fixture::ServingFixture::over(
            self.owners.clone(),
            self.opened.clone(),
        )
    }

    /// Commit only the public witness of this provisioner's genuine exclusive Store creation.
    /// This does not initialize an authentication format or grant any runtime quota.
    pub(crate) async fn commit_creation_witness(
        &self,
    ) -> Result<busbar_kernel::host_record_bootstrap::StoreWitness, String> {
        use busbar_kernel::persistence::scoped::{Outcome, ScopedStore};
        let schema = "test.fixture.principal-creation";
        let owner = ScopedStore::host_private(
            self.opened.clone(),
            "busbar.fixture.principal-creation",
            [schema],
        )
        .map_err(|error| format!("fixture creation owner: {error:?}"))?;
        let outcome = owner
            .put(
                schema,
                b"namespace",
                busbar_contract::Secret::new(self.evidence_sha256.as_bytes().to_vec()),
            )
            .await
            .map_err(|error| format!("fixture creation witness: {error:?}"))?;
        if outcome != Outcome::Applied {
            return Err(format!(
                "fixture creation witness not confirmed: {outcome:?}"
            ));
        }
        Ok(busbar_kernel::host_record_bootstrap::StoreWitness {
            schema: schema.into(),
            key_hex: hex::encode(b"namespace"),
            value_hex: hex::encode(self.evidence_sha256.as_bytes()),
        })
    }

    pub(crate) async fn initialize_principal_format(
        self,
        cfg: &busbar_kernel::config::RootCfg,
        plugins: &busbar_kernel::config::PluginsCfg,
    ) -> Result<crate::root::min3_boot::fixture::Admitted, String> {
        use busbar_kernel::governance::principal_transition as transition;
        let seal = busbar_kernel::seal::acquire();
        let store_sha256 =
            transition::store_fingerprint(&cfg.store.as_ref().map(|store| store.authoring(&seal)))?;
        if store_sha256 != self.store_sha256 {
            return Err(
                "new fixture Store configuration changed before baseline initialization".into(),
            );
        }
        let registry = busbar_kernel::plugins_preflight(
            cfg.store.as_ref(),
            cfg.auth.as_ref(),
            &cfg.identity_providers,
            &cfg.hooks,
            plugins,
            &cfg.export,
        )?;
        let requirements = transition::requirements(cfg, registry.as_ref())?;
        assert!(
            requirements.iter().any(|r| !r.format.is_empty()),
            "this explicit fixture initializer is for admitted marked-auth deployments"
        );
        let witness = self.commit_creation_witness().await?;
        let receipt = transition::FreshNamespace {
            version: 2,
            witness_binding: Some(transition::WitnessBinding {
                instance: "busbar.fixture.principal-creation".into(),
                private: true,
                source_scope: transition::WitnessScope::Unscoped,
            }),
            store_config_sha256: store_sha256.clone(),
            requirements: requirements.clone(),
            witness: Some(witness),
            ephemeral_instance: false,
            exclusive_instance: false,
            creation_evidence_sha256: self.evidence_sha256,
            newly_created_namespace: true,
            sender_quiesced: true,
            backend_quiesced: true,
            actor: "isolated application fixture provisioner".into(),
            reason: "exclusive new database file; construction only, serving not activated".into(),
        };
        transition::initialize_fresh(&receipt, self.opened.clone(), &store_sha256, &requirements)
            .await?;
        Ok(crate::root::min3_boot::fixture::Admitted {
            core: self.opened,
            rules: self.rules,
        })
    }
}

/// Exclusively create the actual database before its first Store open.
/// A retained App or an already existing database cannot supply this provenance.
pub(crate) async fn provision_fresh_application_store(
    cfg: &busbar_kernel::config::RootCfg,
    plugins: &busbar_kernel::config::PluginsCfg,
    directory: &Path,
) -> Result<FreshApplicationStore, String> {
    provision_fresh_application_store_with_backend(cfg, plugins, directory, |backend| backend).await
}

pub(crate) async fn provision_fresh_application_store_with_backend(
    cfg: &busbar_kernel::config::RootCfg,
    plugins: &busbar_kernel::config::PluginsCfg,
    directory: &Path,
    decorate: impl FnOnce(
        std::sync::Arc<dyn busbar_contract::persistence::PersistenceBackend>,
    ) -> std::sync::Arc<dyn busbar_contract::persistence::PersistenceBackend>,
) -> Result<FreshApplicationStore, String> {
    let store = cfg
        .store
        .as_ref()
        .expect("the fixture explicitly selects its Store");
    assert_eq!(
        busbar_contract::json::to_value(&store.settings.authoring(&busbar_kernel::seal::acquire()))
            .expect("the authorized fixture Store settings serialize"),
        application_store_settings(directory),
        "the fixture owns the exact configured application database path"
    );
    let database = directory.join("application.sqlite");
    for suffix in ["application.sqlite-wal", "application.sqlite-shm"] {
        assert!(
            !directory.join(suffix).exists(),
            "no retained database sidecar belongs to this new fixture"
        );
    }
    // Exclusive filesystem creation is the provisioner's evidence, not an empty Store scan.
    drop(
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&database)
            .expect("the fixture exclusively creates its database file before opening the Store"),
    );
    let evidence = busbar_contract::json::to_vec(&busbar_contract::json::json!({
        "database": database, "creation": "exclusive create_new before Store open",
        "fixture": directory, "sender_quiesced": true, "backend_quiesced": true,
    }))
    .expect("fixture creation evidence serializes");
    std::fs::write(
        directory.join("principal-creation-evidence.json"),
        &evidence,
    )
    .expect("retain the actual fixture creation evidence");
    let evidence_sha256 = sha256_hex(&evidence);
    let crate::root::min3_boot::fixture::Fixture {
        backend,
        rules,
        owners,
    } = crate::root::min3_boot::fixture::open(
        cfg,
        plugins,
        std::sync::Arc::new(crate::root::door_steps::Rules::default()),
    )
    .await?;
    let opened = core_over(decorate(backend)).await;
    let seal = busbar_kernel::seal::acquire();
    let store_sha256 = busbar_kernel::governance::principal_transition::store_fingerprint(
        &cfg.store.as_ref().map(|store| store.authoring(&seal)),
    )?;
    Ok(FreshApplicationStore {
        opened,
        rules,
        owners,
        evidence_sha256,
        store_sha256,
    })
}

/// Provision and initialize a genuinely new store fixture before normal app startup, for a
/// deployment that admits no marked auth image (no `x-busbar-principal-format`, whatever the
/// image's arrival). Call only for the first open in a new scratch directory; retained fixtures
/// reopen normally. A deployment that admits a marked image uses `initialize_principal_format`.
pub(crate) async fn bootstrap_fresh_application_store(
    cfg: &busbar_kernel::config::RootCfg,
    plugins: &busbar_kernel::config::PluginsCfg,
    directory: &Path,
) -> Result<crate::root::min3_boot::fixture::Admitted, String> {
    bootstrap_fresh_unmarked(cfg, plugins, directory).await
}

/// Provision and initialize a genuinely new store fixture for a deployment that admits a marked
/// auth image (its admitted schema states `x-busbar-principal-format`, e.g. an auth plugin's
/// live schema): the creation witness and the fresh-namespace continuity receipt, through
/// `initialize_principal_format`. An unmarked deployment uses `bootstrap_fresh_application_store`.
#[allow(dead_code)] // TODO(lint-debt): test-only helper with no remaining caller; delete with its callers.
pub(crate) async fn bootstrap_fresh_marked(
    cfg: &busbar_kernel::config::RootCfg,
    plugins: &busbar_kernel::config::PluginsCfg,
    directory: &Path,
) -> Result<crate::root::min3_boot::fixture::Admitted, String> {
    provision_fresh_application_store(cfg, plugins, directory)
        .await?
        .initialize_principal_format(cfg, plugins)
        .await
}

/// `bootstrap_fresh_marked`, also returning serving over the same admitted Store and open owners,
/// for a fixture that opens its configured (marked) auth instances as serving opens them.
#[allow(dead_code)] // TODO(lint-debt): test-only helper with no remaining caller; delete with its callers.
pub(crate) async fn bootstrap_fresh_marked_serving(
    cfg: &busbar_kernel::config::RootCfg,
    plugins: &busbar_kernel::config::PluginsCfg,
    directory: &Path,
) -> Result<
    (
        crate::root::min3_boot::fixture::Admitted,
        crate::root::min3_boot::fixture::ServingFixture,
    ),
    String,
> {
    let fresh = provision_fresh_application_store(cfg, plugins, directory).await?;
    let serving = fresh.serving();
    Ok((
        fresh.initialize_principal_format(cfg, plugins).await?,
        serving,
    ))
}

/// DESIGN-REFINE R17 (option b): the new namespace of a deployment whose admitted auth images
/// declare no principal format. It writes the creation witness only, and asserts that no
/// requirement names a format: a marked image here would need the continuity receipt the marked
/// initializer writes, never this one.
pub(crate) async fn bootstrap_fresh_unmarked(
    cfg: &busbar_kernel::config::RootCfg,
    plugins: &busbar_kernel::config::PluginsCfg,
    directory: &Path,
) -> Result<crate::root::min3_boot::fixture::Admitted, String> {
    provision_fresh_application_store(cfg, plugins, directory)
        .await?
        .initialize_unmarked(cfg, plugins)
        .await
}

impl FreshApplicationStore {
    /// The unmarked twin of `initialize_principal_format`, for a fixture that provisions its Store
    /// itself (`provision_fresh_application_store_with_backend`, e.g. to observe the backend) over a
    /// deployment whose admitted auth images declare no principal format: the creation witness
    /// only. A marked image here is refused, as `bootstrap_fresh_unmarked` refuses it.
    pub(crate) async fn initialize_unmarked(
        self,
        cfg: &busbar_kernel::config::RootCfg,
        plugins: &busbar_kernel::config::PluginsCfg,
    ) -> Result<crate::root::min3_boot::fixture::Admitted, String> {
        use busbar_kernel::governance::principal_transition as transition;
        let registry = busbar_kernel::plugins_preflight(
            cfg.store.as_ref(),
            cfg.auth.as_ref(),
            &cfg.identity_providers,
            &cfg.hooks,
            plugins,
            &cfg.export,
        )?;
        let requirements = transition::requirements(cfg, registry.as_ref())?;
        assert!(
            requirements.iter().all(|r| r.format.is_empty()),
            "this deployment admits a marked auth image: initialize it with its continuity receipt \
             (`initialize_principal_format`)"
        );
        self.commit_creation_witness().await?;
        Ok(crate::root::min3_boot::fixture::Admitted {
            core: self.opened,
            rules: self.rules,
        })
    }
}

/// The identity of the store this build links: a MIN-3 image on `LINKED.images` (WP3: the door `stores` axis is
/// retired). The build links one store, the default ephemeral one.
pub fn linked_store_module() -> &'static str {
    static NAME: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    NAME.get_or_init(|| {
        crate::LINKED
            .images
            .iter()
            .find_map(|row| {
                let admitted = (row.admit)().ok()?;
                (admitted.kind() == busbar_plugin_abi::types::KindCode::Store)
                    .then(|| admitted.identity().to_owned())
            })
            .expect("the build links a store image")
    })
    .as_str()
}

/// The start stage of this test process (`publish_linked_start`): it runs once.
static START: std::sync::Once = std::sync::Once::new();

/// The `plugins:` block this test process starts with ([`start_with_plugins`]); unset = none.
static START_PLUGINS: std::sync::OnceLock<busbar_kernel::config::PluginsCfg> =
    std::sync::OnceLock::new();

/// Start this test process over `plugins`, as `main`'s start stage reads config.yaml's `plugins:`
/// block before any configuration is read: the start prepare (`publish_linked_start`, which
/// `dist_root_install::install` runs) admits its dropped-in images beside the linked ones. A test
/// whose deployment drops a TRANSPORT into its plugin folder must start this way: the start prepare
/// fixes the process's scheme table from the admitted transports' declarations
/// (`config_validate::schemes::install`), so a process started over no block refuses every later
/// read that admits one more transport, as a node started without it would. Call it after staging
/// the folder and before `dist_root_install::install`, once per process.
///
/// # Panics
/// The start stage already ran, or a block was already given.
pub(crate) fn start_with_plugins(plugins: busbar_kernel::config::PluginsCfg) {
    assert!(
        !START.is_completed(),
        "the start stage already ran over no plugins block: give the block before the install"
    );
    assert!(
        START_PLUGINS.set(plugins).is_ok(),
        "the process starts over one plugins block"
    );
}

/// The start stage's native image prepare, once per test process, as `main`'s `register_root` runs
/// it (`boot::images::publish_start`) before any configuration is read: over the block given to
/// [`start_with_plugins`], else over no `plugins:` block (the linked images alone). The admitted
/// images' secret words, hook facts, scope kinds and operator claims are published. Without it the
/// test process has no native secret word (a `{file: …}` reference read under the linked grammar is
/// refused BUSBAR-3170 at admission) and no operator claim (the operator binding judges none).
pub(crate) fn publish_linked_start() {
    START.call_once(|| {
        let process = crate::root::boot::images::process().expect("the process plugin resources");
        let plugins =
            START_PLUGINS
                .get()
                .cloned()
                .unwrap_or_else(|| busbar_kernel::config::PluginsCfg {
                    enabled: false,
                    ..Default::default()
                });
        let prepared = crate::root::boot::images::prepare(
            &process,
            &busbar_kernel::config::grammar::PhaseOneIn::of(&plugins),
        )
        .map_err(|refusal| refusal.0)
        .expect("the linked images prepare as the start stage prepares them");
        prepared.publish_secrets();
        prepared.publish_hooks();
        prepared.publish_scope_kinds();
        prepared
            .publish_planes()
            .expect("the linked plane images publish one plane list");
        prepared.publish_operator();
    });
}

/// Bind the linked first-party operator credential for this test process, through the production
/// process-start binding, and return the provider key configuration names it by. The start stage's
/// publication runs first, as it does in `main`.
pub fn bind_operator() -> &'static str {
    publish_linked_start();
    busbar_kernel::preflight::install_operator(crate::root::auth_bindings::operator_binding());
    busbar_kernel::config::operator_provider()
}

/// THE FIXTURE OPERATOR CREDENTIAL. 1.6.0 has no open admin posture (ADMIN-API-1.6-ONE-MODEL
/// §8.1.1): a configuration with no admin credential is refused ("auth.admin_auth is not set and no
/// admitted first-party auth plugin states the operator credential"), and a `keys` chain needs an
/// operator with `settings` to mint ("no admin credential can mint a key"). A fixture that boots the
/// linked product states the credential as an operator writes config.yaml (docs/configuration.md,
/// docs/migration-1.6.md#operator-credential): the linked first-party operator is bound at process
/// start ([`bind_operator`], as `main` binds it before any read), and `document` gets its
/// `identity-providers.<operator>` entry with `settings: {sha256: ..}`, the digest of the fixture
/// operator token ([`operator_sha256`]), which [`operator_client`] presents as
/// `Authorization: Bearer`. An entry the document already states is kept. With no `auth.admin_auth`
/// the document takes the closed default chain `[<operator>, keys]`. Nothing is relaxed.
pub fn with_operator<D: serde::Serialize + serde::de::DeserializeOwned>(document: D) -> D {
    state_operator(document, bind_operator())
}

/// [`with_operator`] for a fixture that stages dropped-in images: the start stage runs over its
/// `plugins:` block ([`bind_operator_with_plugins`]), as `main` runs it before any read, so a
/// dropped-in auth image answers its module word in `auth.chain` and `identity-providers`. Once per
/// process, as at boot: a later call (the same images, a rebuild) returns the bound operator.
pub fn with_operator_of<D: serde::Serialize + serde::de::DeserializeOwned>(
    document: D,
    plugins: &busbar_kernel::config::PluginsCfg,
) -> D {
    static BOUND: std::sync::OnceLock<&'static str> = std::sync::OnceLock::new();
    let operator = *BOUND.get_or_init(|| bind_operator_with_plugins(plugins));
    state_operator(document, operator)
}

/// The document is read as a JSON tree; when it states no entry for `operator` one is added and the
/// tree is read back as the caller's document type. A number the caller's JSON library wrote as its
/// lexeme-keeping token map reads back as that number (the token map is its own `Deserialize` door).
fn state_operator<D: serde::Serialize + serde::de::DeserializeOwned>(
    document: D,
    operator: &'static str,
) -> D {
    use busbar_contract::json::JsonValueTrait as _;
    assert!(
        !operator.is_empty(),
        "the linked first-party operator credential binds in the test process"
    );
    let mut tree =
        busbar_contract::json::to_value(&document).expect("the fixture document is a JSON value");
    if !tree["identity-providers"][operator].is_null() {
        return document;
    }
    tree["identity-providers"][operator] = busbar_contract::json::json!({
        "module": operator,
        "settings": { "sha256": operator_sha256() },
    });
    busbar_contract::json::parse_foreign(
        &busbar_contract::json::to_vec(&tree).expect("the fixture document re-encodes"),
    )
    .expect("the fixture document reads back as the caller's document")
}

/// The `auth` block of a deployment that serves no data chain but has the admin credential 1.6
/// requires (BUSBAR-3115): `admin_auth` names the bound first-party operator credential. Pair it
/// with [`operator_identity_providers`].
pub fn operator_auth() -> busbar_contract::json::Value {
    busbar_contract::json::json!({ "chain": [], "admin_auth": [bind_operator()] })
}

/// The `identity-providers` block that gives the bound operator credential its 1.6 settings, the
/// SHA-256 of the test operator token.
pub fn operator_identity_providers() -> busbar_contract::json::Value {
    let operator = bind_operator();
    let mut providers = busbar_contract::json::Map::new();
    providers.insert(
        operator,
        busbar_contract::json::json!({
            "module": operator,
            "settings": { "sha256": busbar_kernel::test_hooks::operator::SETTINGS_SHA256 },
        }),
    );
    providers.into_value()
}

/// The start stage over this process's `plugins:` block, as `boot::images::publish_start` runs it
/// in `main` before any configuration is read: the linked AND dropped-in images' secret words, hook
/// facts, scope kinds, operator claims and native auth images are published (so a dropped-in MIN-3
/// auth image answers its module word), then the operator binds from them. Once per process: call
/// it inside an isolated child, instead of `bind_operator`. Returns the operator's provider key.
pub fn bind_operator_with_plugins(plugins: &busbar_kernel::config::PluginsCfg) -> &'static str {
    let process = crate::root::boot::images::process().expect("the process plugin resources");
    let prepared = crate::root::boot::images::prepare(
        &process,
        &busbar_kernel::config::grammar::PhaseOneIn::of(plugins),
    )
    .map_err(|refusal| refusal.0)
    .expect("the configured images prepare as the start stage prepares them");
    prepared.publish_secrets();
    prepared.publish_hooks();
    prepared.publish_scope_kinds();
    prepared
        .publish_planes()
        .expect("the configured plane images publish one plane list");
    prepared.publish_operator();
    prepared
        .publish_native_auth()
        .expect("the start stage installs the native auth images once");
    busbar_kernel::preflight::install_operator(crate::root::auth_bindings::operator_binding());
    busbar_kernel::config::operator_provider()
}

/// A plane image whose describe states its schema and one scope kind it checks grants under
/// (`D_CHECKED_KIND`), `pool`: the kinds `publish_planes` reads beside its routes' walk kinds. `IMAGE`
/// makes each image its own type, so two of them link as two images.
struct PoolKindPlane<const IMAGE: u8>;

impl<const IMAGE: u8> busbar_plugin_abi::plugin::Open for PoolKindPlane<IMAGE> {
    async fn open(
        _: &'static busbar_plugin_abi::host::Host,
        _: busbar_plugin_abi::need::ChainBytes,
    ) -> Result<Self, busbar_plugin_abi::fail::Fail> {
        Err(busbar_plugin_abi::fail::Fail::unsupported())
    }

    fn check(
        _: &busbar_plugin_abi::host::Host,
        _: &[u8],
        _: &mut busbar_plugin_abi::plugin::Endpoints<'_>,
    ) -> Result<(), busbar_plugin_abi::fail::Fail> {
        Ok(())
    }

    fn describe(d: &mut busbar_plugin_abi::plugin::Describe<'_>) {
        d.schema(r#"{"type":"object"}"#)
            .item_text(busbar_plugin_abi::plane::tag::D_CHECKED_KIND, "pool");
    }
}

impl<const IMAGE: u8> busbar_plugin_abi::Plane for PoolKindPlane<IMAGE> {
    type Session = ();
    fn request(
        &self,
        _: &busbar_plugin_abi::host::Host,
        _: &busbar_plugin_abi::plane::PlaneReq<'_>,
        _: busbar_plugin_abi::types::Bytes<'_>,
        _: &mut busbar_plugin_abi::records::Out<'_>,
    ) -> Result<(), busbar_plugin_abi::fail::Fail> {
        Err(busbar_plugin_abi::fail::Fail::unsupported())
    }
    fn upstream(
        &self,
        _: &busbar_plugin_abi::host::Host,
        _: &mut (),
        _: &busbar_plugin_abi::plane::Target<'_>,
        _: &mut busbar_plugin_abi::records::Out<'_>,
    ) -> Result<(), busbar_plugin_abi::fail::Fail> {
        Err(busbar_plugin_abi::fail::Fail::unsupported())
    }
    fn piece(
        &self,
        _: &busbar_plugin_abi::host::Host,
        _: &mut (),
        _: u32,
        _: u32,
        _: u32,
        _: busbar_plugin_abi::types::Bytes<'_>,
        _: &mut busbar_plugin_abi::records::Out<'_>,
    ) -> Result<(), busbar_plugin_abi::fail::Fail> {
        Err(busbar_plugin_abi::fail::Fail::unsupported())
    }
    fn end(
        &self,
        _: &busbar_plugin_abi::host::Host,
        _: (),
        _: &mut busbar_plugin_abi::records::Out<'_>,
    ) -> Result<(), busbar_plugin_abi::fail::Fail> {
        Err(busbar_plugin_abi::fail::Fail::unsupported())
    }
}

mod pool_kind_plane_a {
    type PoolKindPlane = super::PoolKindPlane<1>;
    busbar_plugin_abi::plugin!(Plane, PoolKindPlane, name: "fixture-pool-kind-plane-a");
}

mod pool_kind_plane_b {
    type PoolKindPlane = super::PoolKindPlane<2>;
    busbar_plugin_abi::plugin!(Plane, PoolKindPlane, name: "fixture-pool-kind-plane-b");
}

/// The start stage's prepared images, holding exactly `images` (each admitted once) under `aliases`
/// (`(identity, alias)`, as the start stage pairs an admitted image with its alias).
fn pool_kind_images(
    images: &[&'static busbar_plugin_abi::plugin::__rt::LinkedPlugin],
    aliases: &[(&str, &str)],
) -> crate::root::boot::images::FileImages {
    use busbar_plugin_loader::instance::{Ceilings, ImagesBuilder};
    let process = crate::root::boot::images::process().expect("the process plugin resources");
    let plugins = busbar_kernel::config::PluginsCfg {
        enabled: false,
        ..Default::default()
    };
    let mut files = crate::root::boot::images::prepare(
        &process,
        &busbar_kernel::config::grammar::PhaseOneIn::of(&plugins),
    )
    .map_err(|refusal| refusal.0)
    .expect("the linked images prepare as the start stage prepares them");
    let mut builder = ImagesBuilder::new(
        &busbar_plugin_abi::host_side::host_vt::HOST,
        std::sync::Arc::clone(process.slots()),
        Ceilings::DEFAULT,
    );
    for &plugin in images {
        builder
            .admit(busbar_plugin_loader::admit::admit_linked(plugin).expect("the fixture admits"))
            .expect("the fixture is described");
    }
    files.images = builder.finish();
    files.aliases = (aliases.iter())
        .map(|(identity, alias)| ((*identity).to_owned(), (*alias).to_owned()))
        .collect();
    files
}

/// A scope kind belongs to exactly one plane IMAGE (`route_record::contested_kind`): grants are
/// judged as (kind, item) alone, so a second image declaring `pool` would let an `allowed_pools`
/// grant reach its members, and limits scoped `pool:<set>` would count across both. Two different
/// images that both declare `pool` refuse the start, naming the kind and both images.
#[test]
fn two_plane_images_declaring_one_scope_kind_refuse_start() {
    let files = pool_kind_images(
        &[&pool_kind_plane_a::PLUGIN, &pool_kind_plane_b::PLUGIN],
        &[
            ("fixture-pool-kind-plane-a", "pools-a"),
            ("fixture-pool-kind-plane-b", "pools-b"),
        ],
    );
    let refused = files
        .publish_planes()
        .expect_err("two plane images declaring one scope kind refuse the start");
    for named in [
        "`pool`",
        "`fixture-pool-kind-plane-a`",
        "`fixture-pool-kind-plane-b`",
    ] {
        assert!(refused.contains(named), "{named} in: {refused}");
    }
}

/// The owner is the image, never the alias: one image served under two aliases declares its kinds
/// twice and contests nothing, so the start publishes its plane list.
#[test]
fn one_plane_image_under_two_aliases_keeps_its_scope_kind() {
    let files = pool_kind_images(
        &[&pool_kind_plane_a::PLUGIN],
        &[
            ("fixture-pool-kind-plane-a", "pools-one"),
            ("fixture-pool-kind-plane-a", "pools-two"),
        ],
    );
    files
        .publish_planes()
        .expect("one image under two aliases owns its scope kind once");
}
