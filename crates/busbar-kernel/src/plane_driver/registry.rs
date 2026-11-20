// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

pub struct BootCtx {
    has_store: bool,

    pub app: Option<std::sync::Arc<crate::state::App>>,

    pub handle: Option<std::sync::Arc<crate::state::AppHandle>>,

    /// The deployment's published key of each plane's own declared signing domain, by plane key.
    /// Only a plane that declares a signing domain has a row.
    pub published_keys: std::collections::BTreeMap<&'static str, PublishedKey>,
}

impl BootCtx {
    pub fn for_hydrate(app: &std::sync::Arc<crate::state::App>) -> Self {
        BootCtx {
            has_store: app
                .governance
                .as_ref()
                .is_some_and(|gov| gov.core_store_handle().is_ok()),
            app: Some(app.clone()),
            handle: None,
            published_keys: std::collections::BTreeMap::new(),
        }
    }

    pub fn for_start(
        handle: &std::sync::Arc<crate::state::AppHandle>,
        published_keys: std::collections::BTreeMap<&'static str, PublishedKey>,
    ) -> Self {
        let has_store = handle
            .load()
            .governance
            .as_ref()
            .is_some_and(|gov| gov.core_store_handle().is_ok());
        BootCtx {
            has_store,
            app: None,
            handle: Some(handle.clone()),
            published_keys,
        }
    }
}

/// The published key of every plane in `decls` that declares a signing domain, by plane key:
/// `publish(domain, kid_prefix)` is the deployment's public half for that domain (`None` = no
/// signing key is configured, and no plane gets a row). A plane that declares none gets no row.
pub fn published_keys_for(
    decls: &[&'static PlaneDecl],
    publish: impl Fn(&str, &str) -> Option<PublishedKey>,
) -> std::collections::BTreeMap<&'static str, PublishedKey> {
    decls
        .iter()
        .filter_map(|d| {
            let domain = d.signing_domain?;
            let prefix = d.signing_kid_prefix?;
            Some((d.key, publish(domain, prefix)?))
        })
        .collect()
}

impl PlaneBootCtx for BootCtx {
    fn has_store(&self) -> bool {
        self.has_store
    }

    fn engine_host(&self) -> std::sync::Arc<dyn busbar_kernel::plane_driver::EngineHost> {
        if let Some(handle) = self.handle.as_ref() {
            crate::plane_driver::engine_host_from_handle(handle)
        } else {
            let app = self.app.as_ref().expect(
                "engine_host runs in the HYDRATE phase (app) or the START phase (handle); one is present",
            );
            crate::plane_driver::engine_host(app)
        }
    }

    fn published_key(&self, plane: &str) -> Option<PublishedKey> {
        self.published_keys.get(plane).cloned()
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

#[cfg(test)]
impl BootCtx {
    pub fn stub() -> BootCtx {
        BootCtx {
            has_store: false,
            app: None,
            handle: None,
            published_keys: std::collections::BTreeMap::new(),
        }
    }
}

/// WHAT ONE ADMITTED PLANE IMAGE STATED AT DESCRIBE, as the composition root read it (R19): its
/// row in [`plane_decls`] is built from these facts alone, whatever the image's arrival (linked or
/// dropped in). Core names no plane here: every word is the image's own or its instance name.
#[derive(Clone, Copy, Debug)]
pub struct DescribedPlane<'a> {
    /// The instance name the image is admitted as: the plane's registry key.
    pub instance: &'a str,
    /// The config key its block is read under (`config::recognizer::section_key`).
    pub section: &'a str,
    /// The scope kinds its routes state (each route's walk kind) and those it checks
    /// (`D_CHECKED_KIND`), distinct, in declared order. The first names one registration.
    pub kinds: &'a [&'a str],
    /// Its declared usage classes (`D_USAGE_CLASS`), in declared order, each with the unit family
    /// its declared unit counts in.
    pub classes: &'a [BillableClassOf<'a>],
    /// Whether it declared legacy names (`D_LEGACY_CLASS`): the plane an unqualified 1.5.5 lane
    /// belongs to, so the fallback plane.
    pub legacy: bool,
    /// The upstream dialect words it declares (`D_DIALECT`), in declared order: the words a
    /// provider entry's `protocol` names this plane by ([`DialectWords`]).
    pub dialects: &'a [&'a str],
}

/// THE DIALECT WORDS THE ADMITTED PLANE IMAGES DECLARE (`D_DIALECT`), each with the one image that
/// declares it. A provider entry's `protocol` names exactly one plane (the entry has no type or
/// plane field), so a dialect word is declared by one admitted plane only: the same class as two
/// planes claiming one root term. Core lists no word and reads none; it compares the images' own
/// words. Every image is admitted through [`Self::admit`], linked and dropped in alike.
#[derive(Debug, Default)]
pub struct DialectWords {
    /// `(word, instance)`, in admission order.
    declared: Vec<(Box<str>, Box<str>)>,
}

impl DialectWords {
    /// Admit `plane`'s dialect words. `Err` when an image admitted before it already declares one
    /// of them, naming both images and the word; nothing of `plane` is recorded then. A word one
    /// image repeats never reaches here: its describe is refused (`DescribeInvalid`).
    pub fn admit(&mut self, plane: &DescribedPlane<'_>) -> Result<(), String> {
        let taken = plane.dialects.iter().find_map(|word| {
            self.declared
                .iter()
                .find(|(declared, _)| **declared == **word)
        });
        if let Some((word, first)) = taken {
            return Err(format!(
                "CONFIG: admitted planes `{first}` and `{second}` both declare the dialect `{word}`; \
                 a provider's `protocol` names exactly one plane, so a dialect word may be declared \
                 by one admitted plane only",
                second = plane.instance,
            ));
        }
        self.declared.extend(
            (plane.dialects.iter()).map(|word| (Box::from(*word), Box::from(plane.instance))),
        );
        Ok(())
    }
}

/// One declared usage class of a [`DescribedPlane`]: `(class, unit family)`.
pub type BillableClassOf<'a> = (&'a str, &'a str);

fn leaked(text: &str) -> &'static str {
    Box::leak(Box::from(text))
}

/// [`DescribedPlane`]'s registry row, made once per admitted plane image at start. The row's hooks
/// are inert: a described plane is served through its port seat, never through a registry hook.
/// The noun one registration is called by (in a not-found answer, an audit action and resource)
/// is the plane's first declared scope kind, else its section. Every declared usage class is a
/// billable class of the row (its `rate_card` units are judged against them like any plane's), and
/// of them the fee units core counts (`per_request`, `per_session`) are its fee units.
#[must_use]
pub fn described_plane(plane: &DescribedPlane<'_>) -> &'static PlaneDecl {
    let noun = leaked(plane.kinds.first().copied().unwrap_or(plane.section));
    let fee_units: &'static [&'static str] = [PER_REQUEST, PER_SESSION]
        .into_iter()
        .filter(|unit| plane.classes.iter().any(|(class, _)| class == unit))
        .collect::<Vec<_>>()
        .leak();
    let billable_classes: &'static [BillableClass] = plane
        .classes
        .iter()
        .map(|(class, family)| BillableClass {
            class: leaked(class),
            family: leaked(family),
        })
        .collect::<Vec<_>>()
        .leak();
    let scope_kinds: &'static [&'static str] = plane
        .kinds
        .iter()
        .map(|kind| leaked(kind))
        .collect::<Vec<_>>()
        .leak();
    let declaration = PlaneDeclaration {
        key: leaked(plane.instance),
        fallback: plane.legacy,
        config_section: leaked(plane.section),
        scope_kinds,
        subject_noun: noun,
        admin_noun: noun,
        audit_kind: noun,
        signing_domain: None,
        signing_kid_prefix: None,
        owned_config_sections: &[],
        billable_classes,
        class_parents: &[],
        fee_units,
        metric_families: &[],
        record_kinds: &[],
        required_config_sections: &[],
        trust_keys: &[],
        caller_credential_refusal: None,
        served_op_classes: &[],
    };
    let hooks = PlaneHooks {
        wire_format_names: |_| &[],
        provider_dialects: |_| &[],
        claims: |_| Vec::new(),
        admission: |_| None,
        build: |_, _| None,
        routes: None,
        openapi: None,
        hydrate: None,
        start: None,
        config_validate: None,
        named_def_list: None,
        named_def_get: None,
        registry_contains: None,
        openapi_schemas: None,
        on_swap: None,
        parse_section: None,
        parse_endpoint: None,
        lower_endpoint: None,
        build_runtime: None,
        viewer: None,
        retain_verify_gates: None,
        default_section: None,
    };
    Box::leak(Box::new(PlaneDecl::assemble(declaration, hooks)))
}

/// The admitted plane images' rows ([`described_plane`]), installed once by the start stage.
static DESCRIBED: std::sync::OnceLock<&'static [&'static PlaneDecl]> = std::sync::OnceLock::new();

fn described_plane_decls() -> &'static [&'static PlaneDecl] {
    DESCRIBED.get().copied().unwrap_or(&[])
}

/// Install the admitted plane images' rows: the start stage calls this once, with every image it
/// admitted (linked and dropped in alike), and the process plane list is folded again over them.
/// The first installation stands; a later one (a second start-stage publication in one process)
/// changes nothing. Two planes declaring themselves the fallback are refused, never picked: the
/// unqualified 1.5.5 lanes belong to exactly one plane.
pub fn install_described_planes(decls: Vec<&'static PlaneDecl>) -> Result<(), String> {
    let fallbacks: Vec<&str> = decls.iter().filter(|d| d.fallback).map(|d| d.key).collect();
    if let [first, second, ..] = fallbacks.as_slice() {
        return Err(format!(
            "CONFIG: two admitted planes declare the 1.5.5 count columns (`{first}` and \
             `{second}`); the unqualified 1.5.5 lanes can belong to only one"
        ));
    }
    if DESCRIBED.set(decls.leak()).is_err() {
        return Ok(());
    }
    let folded: &'static [&'static PlaneDecl] = merged_boot_plane_decls(
        INSTALLED.get().copied().unwrap_or(&[]),
        &[],
        described_plane_decls(),
    )
    .leak();
    *PLANES
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(folded);
    Ok(())
}

/// The process plane list, once folded: `None` until its first read (or a test binary's first
/// publish). Each list is leaked for the process, so a reader copies the `&'static` slice out.
static PLANES: std::sync::RwLock<Option<&'static [&'static PlaneDecl]>> =
    std::sync::RwLock::new(None);

fn published_planes() -> Option<&'static [&'static PlaneDecl]> {
    *PLANES
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

static INSTALLED: std::sync::OnceLock<&'static [&'static PlaneDecl]> = std::sync::OnceLock::new();

pub fn install_planes(decls: &'static [&'static PlaneDecl]) {
    assert!(
        INSTALLED.set(decls).is_ok(),
        "install_planes called twice: there is one composition root, and it registers once"
    );
    assert!(
        published_planes().is_none(),
        "install_planes called after the plane list was first read; register in main before any \
         config load or validation touches a plane"
    );
}

pub use crate::off_path::plane_registry::build_dispatch;
pub(crate) use crate::off_path::plane_registry::merged_boot_plane_decls;

/// The core sections no plane may claim as one of its own (`owned_config_sections`): only
/// kind-neutral ones. A plane's root term and the keys inside its block (`models`, `rate_card`,
/// ...) are the plane's, never listed here (ARCH-PLAN D1, KR-I2).
pub const CORE_OWNED_CONCRETE_SECTIONS: &[&str] =
    &["providers", "limits", "oauth_as", "credentials"];

pub fn plane_decls() -> &'static [&'static PlaneDecl] {
    if let Some(planes) = published_planes() {
        return planes;
    }
    let installed = INSTALLED.get().copied().unwrap_or(&[]);
    let folded: &'static [&'static PlaneDecl] =
        merged_boot_plane_decls(installed, &[], described_plane_decls()).leak();
    // A list another reader folded and published first wins; this fold stays leaked unread.
    PLANES
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get_or_insert(folded)
}

/// Set the process plane list to the fold of the installed declarations plus `registered` (ahead of
/// the described planes), replacing any list set before. The composition root never calls this: it installs
/// once through [`install_planes`]. A test binary that registers planes as it goes publishes each
/// registration set through it.
#[doc(hidden)]
pub fn publish_planes(registered: &[&'static PlaneDecl]) {
    let folded: &'static [&'static PlaneDecl] = merged_boot_plane_decls(
        INSTALLED.get().copied().unwrap_or(&[]),
        registered,
        described_plane_decls(),
    )
    .leak();
    *PLANES
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(folded);
}

/// Every scope kind, `pool` first, then each plane's in plane order, with repeats.
fn scope_kinds_with_repeats() -> impl Iterator<Item = &'static str> {
    std::iter::once("pool").chain(
        plane_decls()
            .iter()
            .flat_map(|d| d.scope_kinds.iter().copied()),
    )
}

/// Every scope kind once, at its first appearance: the scope-kind index order.
fn distinct_scope_kinds() -> impl Iterator<Item = &'static str> {
    scope_kinds_with_repeats()
        .enumerate()
        .filter(|&(i, k)| !scope_kinds_with_repeats().take(i).any(|seen| seen == k))
        .map(|(_, k)| k)
}

#[cfg(any(test, feature = "test-support"))]
pub fn scope_kind_at(idx: u32) -> Option<&'static str> {
    distinct_scope_kinds().nth(idx as usize)
}

pub fn scope_kind_index(kind: &str) -> Option<u32> {
    distinct_scope_kinds()
        .position(|k| k == kind)
        .map(|i| i as u32)
}

pub fn plane_decl_for(key: &str) -> Option<&'static PlaneDecl> {
    plane_decls().iter().copied().find(|d| d.key == key)
}

pub fn plane_decl_for_config_section(section: &str) -> Option<&'static PlaneDecl> {
    plane_decls()
        .iter()
        .copied()
        .find(|d| d.config_section == section)
}

pub struct BuildCtx<'a> {
    pub endpoint_slot: Option<std::sync::Arc<dyn std::any::Any + Send + Sync>>,

    pub plane_defs: &'a std::collections::BTreeMap<
        &'static str,
        Box<dyn crate::config::plane_sections::PlaneCfg>,
    >,
    pub public_url: Option<&'a str>,

    pub prior: Option<&'a dyn crate::plane_driver::slots::PlaneSlots>,

    pub providers: Option<&'a crate::config::ResolvedProviders>,
}

pub(crate) type BootHook = fn(&dyn PlaneBootCtx) -> Result<(), String>;

/// THE DEPLOYMENT'S PUBLISHED KEY for one plane's declared signing domain, computed core-side and
/// handed to that plane's [`PlaneDecl::start`] hook as PUBLIC values ONLY: the `kid` (the plane's
/// declared prefix + the deployment key id) and the base64 Ed25519 SPKI an operator hands a
/// counterparty out of band to pin this deployment by. Deliberately NOT the signer and NOT its
/// seed: a boot hook publishes the public half, it never signs, so no signing material crosses this
/// seam (invariant (a)). A plane asks for it by declaring a signing domain; what it signs is the
/// plane's business.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishedKey {
    pub kid: String,
    pub spki_base64: String,
}

pub trait PlaneBootCtx {
    fn has_store(&self) -> bool;

    /// The published key of `plane`'s own declared signing domain; `None` when the plane declares
    /// none or no signing key is configured.
    fn published_key(&self, plane: &str) -> Option<PublishedKey>;

    fn engine_host(&self) -> std::sync::Arc<dyn crate::plane_driver::EngineHost>;

    fn as_any(&self) -> &dyn std::any::Any;
}

pub use busbar_contract::plane::{check_owned_config_claims, BillableClass, PlaneDeclaration};
pub use busbar_contract::plane::{PER_REQUEST, PER_SESSION, TOKEN_FAMILY};

/// DECLARES THE PLANE BEHAVIOUR TABLE ONCE and derives both of its shapes from the one field list:
/// [`PlaneHooks`], what a plane hands over BESIDE its contract [`PlaneDeclaration`], and
/// [`PlaneDecl`], the row the registry holds — the declaration plus every hook, flat, so a reader
/// names `decl.claims` and `decl.key` alike (the data through `Deref`). [`PlaneDecl::assemble`] is
/// the one join, and it is the kernel's: a plane crate never builds a `PlaneDecl`.
macro_rules! plane_behaviour {
    ($($(#[$m:meta])* $f:ident: $t:ty,)*) => {
        /// A PLANE'S BEHAVIOUR — every hook the kernel runs for it, and nothing it states about
        /// itself (that is its contract [`PlaneDeclaration`]). Typed by kernel seams, so it stays
        /// kernel-side; [`PlaneDecl::assemble`] folds it with the declaration into the registry row.
        pub struct PlaneHooks { $($(#[$m])* pub $f: $t,)* }

        /// THE REGISTRY ROW: a plane's contract [`PlaneDeclaration`] (read through `Deref`, so
        /// `decl.key` is the declaration's key) and its [`PlaneHooks`], flat. Built only by
        /// [`PlaneDecl::assemble`] or, in a test, by a literal naming both halves.
        ///
        /// A hook that reads its plane's own row is handed it (`&PlaneDecl`): a plane served through
        /// its door carries the door it was folded from ([`Self::door`]) in the row itself, so the
        /// row is everything its hooks read.
        pub struct PlaneDecl {
            /// The facts the plane states about itself — contract data.
            pub declaration: PlaneDeclaration, $($(#[$m])* pub $f: $t,)*
            /// THE DOOR THIS ROW WAS FOLDED FROM ([`crate::plane_driver::door::fold`]), or `None`
            /// for a plane whose hooks are its own code.
            pub door: Option<&'static crate::plane_driver::door::DoorRow>,
        }

        impl PlaneDecl {
            /// JOIN a plane's contract declaration and its behaviour into the registry row.
            pub const fn assemble(declaration: PlaneDeclaration, hooks: PlaneHooks) -> PlaneDecl {
                PlaneDecl { declaration, $($f: hooks.$f,)* door: None }
            }
        }
    };
}

pub(crate) use crate::off_path::plane_registry::{
    ConfigValidateHook, OpenapiHook, OpenapiSchemasHook,
};

/// [`PlaneDecl::routes`]: the plane's neutral data routes, from its runtime slot.
pub(crate) type RoutesHook = fn(&dyn std::any::Any) -> Vec<crate::plane_routes::PlaneRouteSpec>;

/// [`PlaneDecl::named_def_list`]: the plane's registrations, projected for the admin list.
pub(crate) type NamedDefListHook =
    fn(&PlaneDecl, &dyn crate::plane_driver::slots::PlaneSlots) -> Vec<crate::api::NamedDefView>;

/// [`PlaneDecl::named_def_get`]: one registration by name, projected for the admin read.
pub(crate) type NamedDefGetHook = fn(
    &PlaneDecl,
    &dyn crate::plane_driver::slots::PlaneSlots,
    &str,
) -> Option<crate::api::NamedDefView>;

/// [`PlaneDecl::registry_contains`]: whether a name is a live registration.
pub(crate) type RegistryContainsHook =
    fn(&PlaneDecl, &dyn crate::plane_driver::slots::PlaneSlots, &str) -> bool;

/// [`PlaneDecl::parse_section`]: the plane's registry section, parsed.
pub(crate) type ParseSectionHook =
    fn(
        &PlaneDecl,
        &busbar_contract::yaml::Value,
    ) -> Result<Box<dyn crate::config::plane_sections::PlaneCfg>, String>;

/// [`PlaneDecl::parse_endpoint`]: the plane's endpoint block, parsed.
pub(crate) type ParseEndpointHook =
    fn(
        &PlaneDecl,
        &busbar_contract::yaml::Value,
    ) -> Result<Box<dyn crate::config::plane_sections::PlaneEndpointCfg>, String>;

/// [`PlaneDecl::lower_endpoint`]: the plane's endpoint block, lowered to its runtime resource.
pub(crate) type LowerEndpointHook =
    fn(
        &dyn crate::config::plane_sections::PlaneEndpointCfg,
    ) -> Result<std::sync::Arc<dyn std::any::Any + Send + Sync>, String>;

/// [`PlaneDecl::build_runtime`]: the plane's per-generation runtime object.
pub(crate) type BuildRuntimeHook = fn(
    &dyn std::any::Any,
    Option<&dyn crate::plane_driver::slots::PlaneSlots>,
) -> std::sync::Arc<dyn std::any::Any + Send + Sync>;

/// [`PlaneDecl::viewer`]: the plane's runtime slot, viewed as routing tables.
pub(crate) type ViewerHook = fn(
    &(dyn std::any::Any + Send + Sync),
) -> &dyn crate::plane_driver::route_tables::EngineTablesView;

#[cfg(feature = "openapi-schema")]
pub(crate) const fn stated_schemas_hook() -> Option<OpenapiSchemasHook> {
    Some(crate::off_path::plane_registry::stated_schemas)
}

#[cfg(not(feature = "openapi-schema"))]
pub(crate) const fn stated_schemas_hook() -> Option<OpenapiSchemasHook> {
    None
}

impl std::ops::Deref for PlaneDecl {
    type Target = PlaneDeclaration;
    fn deref(&self) -> &PlaneDeclaration {
        &self.declaration
    }
}

plane_behaviour! {
    /// The distinct WIRE FORMATS this plane translates between, named. A FUNCTION rather than a
    /// slice for exactly one reason, and it is the reason the field is worth its indirection: a
    /// plane may answer from a live registry (`busbar_kernel::ingress::protocols::known_protocols`),
    /// so a new dialect does not depend on anybody remembering to bump a literal here.
    /// A plane whose list is constant returns a `&'static` slice and pays nothing.
    ///
    /// `Plane::wire_formats` stays DERIVED from this list.
    wire_format_names: fn(&PlaneDecl) -> &'static [&'static str],

    /// THE DIALECTS A PROVIDER'S `protocol` MAY NAME, of those this plane speaks, in its order
    /// A door plane's
    /// are the dialects its tail's `dialect_auth` lines flag `DIALECT_PROVIDER`. The boot accepts a
    /// provider whose `protocol` some registered plane lists here, and its refusal lists them all.
    provider_dialects: fn(&PlaneDecl) -> &'static [&'static str],

    /// THE PATHS THIS PLANE ANSWERS ON, and the wire format each is spoken in, computed from the
    /// plane's own RUNTIME OBJECT (its app slot, type-erased as `&dyn Any`). Every `(path, wire)`
    /// this returns is mounted into `PlaneDispatch` and — since `PlaneDispatch::admission_for`
    /// resolves the RFC 8707 audience THROUGH the mount table — becomes a path where a token's `aud`
    /// is checked. A plane that answers on a path it does NOT return here has left a confused-deputy
    /// hole: the door where any resource's token is admitted. So the invariant this list upholds is:
    /// every path a plane answers on is a path it claims here. A plane may return several claims
    /// (an HTTP path and a gRPC service path a client derives from its `.proto` and cannot be
    /// pointed elsewhere).
    ///
    /// Returns the empty vec when the plane mounts nothing (an outbound-only deployment, or a
    /// plane the operator did not configure — its slot is then absent and this is not called).
    claims: fn(&dyn std::any::Any) -> Vec<(String, &'static str)>,

    /// THE ADMISSION FACTS this plane binds — the audience a token presented at its door must carry,
    /// and where a refused caller is sent to get one — computed from the same runtime object. `None`
    /// when the plane has no RECEIVING side to admit anyone to (no `public_url`); a plane
    /// that [`Self::claims`] a path but returns `None` here is refused at boot by `build_dispatch`
    /// rather than left serving an unauthenticated resource (ratchet R2).
    admission: fn(&dyn std::any::Any) -> Option<super::dispatch::PlaneAdmission>,

    /// BUILD THE PLANE'S RUNTIME OBJECT for one config generation, type-erased as
    /// `Arc<dyn Any + Send + Sync>` — the app-state SLOT that [`Self::claims`] and [`Self::admission`]
    /// above are computed from. Returns `None` when the plane is not configured for this generation
    /// (no section, or a section with no receiving side), matching what the section's mere absence
    /// has always meant.
    ///
    /// A plane with no single runtime object to erase (its state is many `App` fields it reads
    /// directly, not one object) returns `None`
    /// unconditionally — it contributes no slot, exactly as [`Self::claims`] already returns nothing
    /// for it.
    build: fn(&PlaneDecl, &BuildCtx) -> Option<std::sync::Arc<dyn std::any::Any + Send + Sync>>,

    /// THE PLANE'S DATA ROUTES, described NEUTRALLY (S4a Option A) — the one seam a plane contributes
    /// its data-plane routes through, naming no core router type. From the plane's own runtime slot
    /// (type-erased `&dyn Any`), the plane returns a flat list of
    /// [`crate::plane_routes::PlaneRouteSpec`] — each a `(path, method, auth, handler)`
    /// where the handler is a neutral async fn over a
    /// [`crate::plane_routes::PlaneReqCtx`], never an `axum` extractor or `Arc<AppHandle>`.
    /// The CORE adapter (`busbar_kernel::router::mount_plane_routes`) iterates the specs and, per spec,
    /// calls the EXISTING `CoreRouter::route` with the same `(path, method, auth)`, so the
    /// `CoreRouteTable` rows are byte-identical to the ones a core-typed handler would record — only
    /// the handler's shape sits behind the neutral seam.
    ///
    /// `None` for a plane that answers on no data path of its own (one whose endpoints are the
    /// protocol catch-all, mounted in `base_data_router` directly rather than through this seam).
    routes: Option<RoutesHook>,

    /// CONTRIBUTE THE PLANE'S OpenAPI PATH FRAGMENT — a JSON object whose keys are the ABSOLUTE admin
    /// paths this plane's verbs answer on and whose values are the OpenAPI path items. Merged into the
    /// admin document in declaration order. `None` for a plane that contributes no admin path. A plane
    /// that answers admin paths MUST return a non-empty object here.
    // Read only by the OpenAPI generator (feature `openapi-schema`) and the non-vacuity floor test; a
    // default `--no-default-features` build has neither, so the field is genuinely unread there.
    openapi: Option<OpenapiHook>,

    /// RESTORE THIS PLANE'S DURABLE STATE, in order, BEFORE a listener is bound — the plane half of
    /// `busbar_kernel::boot::hydrate_all`. The [`PlaneBootCtx`] reports admitted Store availability
    /// without exposing a backend or the core persistence facade. Durable work runs through host
    /// services, so a hook cannot access the append-only audit chain. `None` for
    /// a plane with no durable state to restore. A hook returning `Err` REFUSES BOOT:
    /// `busbar_kernel::boot::hydrate_all` propagates it with `?`, so a plane cannot half-restore and serve.
    hydrate: Option<BootHook>,

    /// START THIS PLANE'S BOOT-TIME WORK, AFTER the listeners are built — the plane half of
    /// `busbar_kernel::boot::start_planes`. Handed the same [`PlaneBootCtx`], now carrying the live app
    /// handle, the shutdown broadcast a spawned loop exits on and, for a plane that declares a signing
    /// domain, the deployment's PUBLISHED key of that domain ([`PlaneBootCtx::published_key`]; never
    /// its seed). Since verify-on-call replaced the background sweep, no start hook spawns a reverify
    /// loop. `None` for a plane that starts
    /// nothing. A hook returning `Err` REFUSES BOOT — an outbound identity that does not resolve is a
    /// startup failure, never a warning — so `busbar_kernel::boot::start_planes` propagates it with `?`.
    start: Option<BootHook>,

    /// VALIDATE ONE RAW NAMED-DEFINITION DOCUMENT for this plane's config section — the write-path
    /// grammar the admin API enforces so a definition the API accepts is exactly one `config.yaml`
    /// would accept. Handed the entry `name` and its raw definition document, it parses that document
    /// into the plane's own typed config and applies the plane's VALUE-level rules (a pin matching
    /// its material, durations parsing, no cross-plane hook reference),
    /// returning `Ok(())` or the SAME error string boot produces — because the plane's own
    /// `Deserialize`/boot path reaches the identical function. It is the seam that lets
    /// `config::named_map::NamedMapSection::parse_def` validate a plane section's write
    /// without core naming any plane's validate function.
    ///
    /// `None` for a plane whose section is not a 1.5.3 named-definition map (a plane whose entries
    /// live in core's `pools:`, which keeps its own richer validation, or a plane that owns no
    /// config section of its own).
    config_validate: Option<ConfigValidateHook>,

    /// PROJECT THIS PLANE'S NAMED-DEFINITION REGISTRATIONS onto the shared read view — the plane half
    /// of the generic `GET /api/v1/admin/<section>` list, so `admin::v1::service` reads a plane's
    /// registrations without naming the plane's config or view types. Returns the empty vec for a
    /// plane with no live registry this generation. `None` for a plane whose section is not a
    /// named-definition map.
    ///
    /// Handed the neutral [`crate::plane_driver::slots::PlaneSlots`] seam (NOT `&App`), so a plane crate reads
    /// its own per-generation runtime object off the snapshot without the callback naming a core type;
    /// an in-core plane recovers its snapshot through the seam's `as_any` hatch.
    named_def_list: Option<NamedDefListHook>,

    /// PROJECT ONE NAMED-DEFINITION REGISTRATION by name onto the shared read view — the single-entry
    /// twin of [`Self::named_def_list`], the plane half of `GET /api/v1/admin/<section>/{name}`.
    /// `None` (the fn returns `None`) when the plane has no entry by that name; the FIELD is `None` for
    /// a plane with no named-definition map. Handed the same neutral [`crate::plane_driver::slots::PlaneSlots`]
    /// seam as [`Self::named_def_list`].
    named_def_get: Option<NamedDefGetHook>,

    /// IS `name` A LIVE REGISTRATION on this plane's effective snapshot — the read-side membership
    /// check the admin write path consults so it names no plane registry type. `None` for a plane with
    /// no named-definition map.
    registry_contains: Option<RegistryContainsHook>,

    /// ATTACH THIS PLANE'S ADMIN TRUST-VERB SCHEMAS to the OpenAPI document — the plane half of the
    /// schema pass in `busbar_core_admin::v1::json::handlers::openapi_doc`. Handed the SHARED response
    /// and request [`schemars::SchemaGenerator`]s and the `paths` map, it registers its own view/body
    /// types into `#/components/schemas` and attaches their `$ref`s onto the paths its [`Self::openapi`]
    /// fragment inserted — so `handlers` names no plane's view type and the document
    /// stays byte-identical. `None` for a plane with no admin verbs.
    ///
    /// The FIELD is unconditional and only its type ([`OpenapiSchemasHook`]) follows the
    /// `openapi-schema` feature, so a plane that supplies `None` builds whichever crate turned the
    /// kernel's feature on.
    openapi_schemas: Option<OpenapiSchemasHook>,

    /// CARRY THIS PLANE'S ENGINE-OWNED STATE ACROSS A CONFIG SWAP — the plane half of
    /// `busbar_kernel::state::AppHandle::swap`. Run once per swap, AFTER the next snapshot is fully built
    /// and BEFORE it is published, with the PRIOR and NEXT snapshots each type-erased as `&dyn Any`.
    /// A plane whose runtime state is rebuilt from config on every apply carries nothing and sets this
    /// `None`; a plane that holds live state which deliberately OUTLIVES an apply (a connection pool,
    /// an accumulated-sightings cache) uses this to reconcile that state to the next generation —
    /// today, retiring the pooled children of a registration the next generation no longer declares,
    /// so a deleted registration's process does not run on unreferenced and unreachable.
    ///
    /// The erased pair is the plane's own runtime state to read and reconcile — never a `Store`, a
    /// `GovCtx`, or an `audit::Chain`. A plane whose swap-time work needs one of those is not cleanly
    /// separable through this seam.
    on_swap: Option<
        fn(prior: &dyn crate::plane_driver::slots::PlaneSlots, next: &dyn crate::plane_driver::slots::PlaneSlots),
    >,

    /// PARSE THIS PLANE'S TOP-LEVEL REGISTRY SECTION from a positionless `busbar_contract::yaml::Value` into its
    /// own typed config, boxed as the neutral [`crate::config::plane_sections::PlaneCfg`] — the seam
    /// a plane's registry section deserializes through, so core names no plane config type.
    /// `None` for a plane with no registry section.
    parse_section: Option<ParseSectionHook>,

    /// PARSE THIS PLANE'S TOP-LEVEL ENDPOINT block (a plane's own door block) from a positionless
    /// `busbar_contract::yaml::Value`, boxed as the neutral [`crate::config::plane_sections::PlaneEndpointCfg`] — the seam
    /// a plane's endpoint block deserializes through. `None` for a plane with no endpoint block.
    parse_endpoint: Option<ParseEndpointHook>,

    /// LOWER THIS PLANE'S ENDPOINT block into its validated runtime resource, type-erased as
    /// `Arc<dyn Any>` — the seam `config::resolve` derives the endpoint resource through, so core derives the
    /// validated resource without naming the plane's resource type. An `Err` is collected into the
    /// resolve error list verbatim. `None` for a plane with no endpoint block.
    lower_endpoint: Option<LowerEndpointHook>,

    /// BUILD THIS PLANE'S PER-GENERATION RUNTIME OBJECT from its type-erased registry section — the
    /// seam `appbuild` composes a plane's runtime slot (`plane_slots[runtime_slot_key(<decl key>)]`) through,
    /// so core names no plane runtime type. The first argument is the plane's own section, erased as
    /// `&dyn Any` (its `PlaneCfg::as_any`); `prior` is the previous generation's snapshot for
    /// carry-over, read through the neutral [`crate::plane_driver::slots::PlaneSlots`] seam (NOT `&App`).
    /// `None` for a plane whose runtime is not carried through this seam (one that builds its slot in
    /// [`Self::build`], or whose state is the many `App` fields it already reads).
    build_runtime: Option<BuildRuntimeHook>,

    /// PROJECT THIS PLANE'S PER-GENERATION RUNTIME SLOT into the NEUTRAL [`crate::plane_driver::route_tables::EngineTablesView`]
    /// read seam — the cold/scrape-path viewer the core-resident `/metrics`, `/v1/models` and telemetry
    /// label readers reach a data-plane's routing tables through WITHOUT naming the plane's concrete
    /// `Lane`/`WeightedLane`/runtime type. The argument is the plane's own runtime object (the value
    /// `build_runtime` inserted into `plane_slots[runtime_slot_key(<decl key>)]`), erased as `&dyn Any`;
    /// the plane downcasts it to its own runtime type inside the plane crate and returns a borrow as the
    /// substrate trait object. Core's [`crate::plane_driver::slots::PlaneSlots`]-driven `engine_tables_view` calls
    /// this at most once per scrape/discovery read and falls back to the kernel's own
    /// [`crate::plane_driver::route_tables::ConfigTables`] when the plane contributed no runtime slot (the zero-plane binary).
    /// `None` for a plane whose runtime exposes no routing tables (it contributes no
    /// `EngineTablesView`).
    viewer: Option<ViewerHook>,

    /// PRUNE THIS PLANE'S VERIFY-ON-CALL COALESCING STATE to the subjects the freshly-built generation
    /// still fronts — the seam `appbuild` runs after building the `App`, so the carried per-subject
    /// flights/latches do not leak one dead entry per removed registration. `None` for a plane with no
    /// verify-on-call gate.
    retain_verify_gates: Option<fn(&dyn crate::plane_driver::slots::PlaneSlots)>,

    /// THIS PLANE'S EMPTY REGISTRY SECTION, boxed as the neutral [`crate::config::plane_sections::PlaneCfg`] —
    /// the value a plane's registry section takes when the section is ABSENT, so the default is the
    /// plane's own `Default` rather than a re-parse of an empty document. `None` for a plane with no
    /// registry section.
    default_section: Option<fn(&PlaneDecl) -> Box<dyn crate::config::plane_sections::PlaneCfg>>,
}

#[cfg(test)]
#[path = "tests/registry_memo_tests.rs"]
mod registry_memo_tests;

#[cfg(test)]
#[path = "tests/published_trust_key_tests.rs"]
mod published_trust_key_tests;

#[cfg(test)]
#[path = "tests/described_plane_tests.rs"]
mod described_plane_tests;

#[cfg(test)]
#[path = "tests/dialect_words_unique.rs"]
mod dialect_words_unique;
