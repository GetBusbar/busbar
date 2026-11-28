// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The actual admitted auth arm of the existing native Store fixture: every configured
//! `identity-providers` instance opened as serving opens it (`prepare_serving`), held in the
//! candidate's native auth set (`min3_auth::AuthSet`) whose data chains the listener slots bind.

use super::*;

/// Retain this owner for as long as a chain of [`AuthFixture::set`] verifies.
pub(crate) struct AuthFixture {
    /// The candidate's native auth set over the opened instances.
    pub(crate) set: Arc<crate::root::min3_auth::AuthSet>,
    _owners: Arc<Owners>,
    _needs: Arc<Needs>,
}

impl AuthFixture {
    /// Precondition for a fixture whose chain verifies a signed credential: each named instance
    /// holds its issuer's key set, refreshed as core's scheduled refresh refreshes it (an
    /// instance's own open fetches it only best-effort, and a failure there is only logged). A
    /// refresh that fails names the instance and the port's error, rather than leaving every
    /// genuine credential to be refused as unverifiable.
    pub(crate) async fn warm(&self, names: &[&str]) {
        let opened = names
            .iter()
            .filter(|name| !busbar_kernel::auth::native_chain::BuiltIn::is(name));
        for name in opened {
            let instance = self
                .set
                .get(name)
                .unwrap_or_else(|| panic!("identity-providers.{name} is an opened instance"));
            let cx = busbar_ports::CallCx {
                deadline: std::time::Instant::now() + Duration::from_secs(30),
                request_id: 1,
                stack: Default::default(),
                mono_ns: 0,
                ledger: busbar_ports::ledger::LedgerKey::NONE,
            };
            instance
                .opened
                .port
                .refresh(cx)
                .await
                .unwrap_or_else(|error| {
                    panic!("identity-providers.{name} fetches its key set: {error:?}")
                });
        }
    }
}

/// Settle `app`'s issuer of core credentials as serving composition settles it
/// (`min3_boot`, after the planes): over the audiences of the plane instances that serve HTTP
/// routes. A fixture that opens no plane has none, so it settles with none. Until it is settled the
/// issuer fails closed and no credential is admitted.
pub(crate) async fn settle_issuer(app: &busbar_kernel::state::App) -> Result<(), String> {
    busbar_kernel::issuer::seam::settle(app.issuer(), Vec::new()).await
}

impl ServingFixture {
    /// Open every auth instance `cfg` configures, through the images this fixture's bootstrap
    /// admitted, under the serving Needs over the same native CoreStore and secret prefix, and
    /// hold them in the auth set with `app`'s credential and replay owners, as serving does.
    ///
    /// Serving opens them after boot installed the process's one reactor
    /// (`connector::boot`); so does this. An instance's outbound I/O (an auth plugin's key-set fetch at
    /// open and on `KEYS_STALE`) registers its sockets there, and without it every fetch fails:
    /// a genuine credential would never verify.
    pub(crate) async fn auth(
        &self,
        cfg: &RootCfg,
        app: &busbar_kernel::state::App,
    ) -> Result<AuthFixture, String> {
        crate::root::connector::install_io_reactor();
        self.owners.instances.check(cfg)?;
        // Serving settles the generation's issuer once its planes have settled; this fixture
        // opens none, so the chain it holds judges against a settled issuer as serving's does.
        settle_issuer(app).await?;
        let built = &self.owners.built;
        let configured: Vec<Configured> = configured_after_store(cfg, &[], Vec::new())?
            .into_iter()
            .filter(|instance| instance.kind == KindCode::Auth)
            .collect();
        // No plane opens here with route auth facts written.
        let no_plane_facts = Default::default();
        let specs = specifications(
            &configured,
            cfg.public_url.as_deref(),
            &no_plane_facts,
            false,
        );
        let provisioning = crate::root::provisioning::prepare(
            Arc::clone(&self.core),
            Arc::new(LogEvents),
            Vec::new(),
        )
        .await?;
        let records = Arc::new(StoreRecords::new(Arc::clone(&self.core)));
        let needs = built.needs_for(
            Arc::clone(&self.owners.prefix),
            Arc::clone(&records),
            Arc::clone(&provisioning.directory),
        );
        let refs = self.owners.prefix.refs();
        let mut opened = Vec::with_capacity(specs.len());
        for (_, spec) in &specs {
            let prepared = built
                .registry
                .reserve(spec)
                .map_err(|error| format!("{error:?}"))?;
            let who = Namespace {
                plugin: Arc::from(prepared.identity()),
                name: Arc::from(prepared.name()),
                instance: prepared.id(),
                slot: prepared.slot(),
            };
            let opening = built
                .registry
                .open_auth_reserved_with_metadata(prepared, &needs, &refs)
                .await
                .map_err(|error| format!("identity-providers.{}: {error:?}", who.name))?;
            opened.push(crate::root::min3_auth::OpenedAuth {
                who,
                port: opening.port,
                methods: opening.methods,
                limits: opening.limits,
                out_of_process: false,
            });
        }
        let owners = crate::root::min3_admin_auth::owners(app, &cfg.min3, &opened, records)?;
        // The fields the chain's `keys` member reads a key from, as serving composes its set.
        let key_carriers = cfg
            .auth
            .as_ref()
            .map(|auth| auth.key_carriers())
            .transpose()?
            .unwrap_or_default();
        let set = crate::root::min3_auth::AuthSet::new(
            opened,
            &provisioning.holds,
            owners,
            Duration::from_secs(cfg.min3.unknown_key_refresh_s),
        )?
        .reading_keys_from(key_carriers);
        Ok(AuthFixture {
            set: Arc::new(set),
            _owners: Arc::clone(&self.owners),
            _needs: needs,
        })
    }

    /// `app`'s native admin authority installed as root installs it before it publishes a
    /// candidate (`min3_admin_auth::install`), over the auth instances `cfg` configures opened as
    /// serving opens them ([`Self::auth`]). A native (MIN-3) auth image named by `auth.admin_auth`
    /// is judged only by that chain (the door axis opens nothing for it), so an App built by hand
    /// and served without it refuses every admin credential. Each instance in `warm` holds its
    /// issuer's key set first ([`AuthFixture::warm`]). The returned owner is retained for as long
    /// as the App serves.
    pub(crate) async fn install_admin(
        &self,
        cfg: &RootCfg,
        app: &mut busbar_kernel::state::App,
        warm: &[&str],
    ) -> Result<AuthFixture, String> {
        let auth = self.auth(cfg, app).await?;
        auth.warm(warm).await;
        let epoch = app
            .config_generation
            .load(std::sync::atomic::Ordering::Acquire);
        crate::root::min3_admin_auth::install(app, Arc::clone(&auth.set), epoch)?;
        Ok(auth)
    }
}
