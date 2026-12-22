// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Native plugin registry: admitted images, instance/slot tables, error books, and boot planning.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use arc_swap::ArcSwapOption;
use busbar_contract::json;
use busbar_contract::secure::{JsonKind, SecureJson, SecureJsonView, SecureVec};
use busbar_plugin_sdk::fail::{refused, CallError};
use busbar_plugin_sdk::host::Host;
use busbar_plugin_sdk::host_side::answer::Answer;
use busbar_plugin_sdk::host_side::caller::{
    transport_verdict, Accept, BoxFut, InstanceLimits, Verdict,
};
use busbar_plugin_sdk::host_side::driver::Image;
use busbar_plugin_sdk::host_side::entry;
use busbar_plugin_sdk::host_side::needs::Needs;
use busbar_plugin_sdk::host_side::out_bufs::BufQueues;
use busbar_plugin_sdk::host_side::scrub::{Scrub, ScrubInventory};
use busbar_plugin_sdk::host_side::watch::ENTRY_DESCRIBE;
use busbar_plugin_sdk::need::need_flag;
#[cfg(test)]
use busbar_plugin_sdk::need::{egress, op};
#[cfg(test)]
use busbar_plugin_sdk::records::EndpointRec;
use busbar_plugin_sdk::records::{tag, CeilingRec, Records};
use busbar_plugin_sdk::types::KindCode;

use crate::admit::Admitted;
use crate::chains::{self, OwnedSpec};
use crate::refusal::{Refusal, RefusalCode};
use busbar_plugin_sdk::ffi::kind as k;
use busbar_ports::auth::{AuthPort, IssuedShape};
use busbar_ports::binder::{ConfigBinder, RefSource};
use busbar_ports::export::ExportPort;
use busbar_ports::hook::HookPort;
use busbar_ports::plane::PlanePort;
use busbar_ports::secret::{SecretPort, SugarDecl};
use busbar_ports::store::StoreHandle;
use busbar_ports::transport::TransportPort;
use busbar_ports::PluginCode;

/// Settled limits, method table, and pinned browser-login redirect origins for an auth instance.
pub struct AuthOpening {
    pub port: Arc<dyn AuthPort>,
    pub limits: InstanceLimits,
    pub methods: u64,
    pub authorization: authorization::AuthorizationOrigins,
}

/// Builder for admitting and describing images before binding or opening instances.
pub struct ImagesBuilder {
    host: &'static Host,
    slots: Arc<SlotTable>,
    ceilings: Ceilings,
    entries: Vec<ImageEntry>,
    sugars: Vec<SugarDecl>,
    issued: Vec<(Box<str>, IssuedShape)>,
}

/// Immutable admitted image leases and describe facts for one configuration read.
#[derive(Clone)]
pub struct Images {
    host: &'static Host,
    slots: Arc<SlotTable>,
    ceilings: Ceilings,
    entries: Vec<ImageEntry>,
    sugars: Vec<SugarDecl>,
    issued: Vec<(Box<str>, IssuedShape)>,
}

impl ImagesBuilder {
    pub fn new(host: &'static Host, slots: Arc<SlotTable>, ceilings: Ceilings) -> Self {
        Self {
            host,
            slots,
            ceilings,
            entries: Vec::new(),
            sugars: Vec::new(),
            issued: Vec::new(),
        }
    }
    /// Returns `(identity, signer)` for the admitted image already claiming `word`.
    pub fn claimant(&self, word: &str) -> Option<(&str, &crate::admit::Signer)> {
        self.entries
            .iter()
            .find(|e| &*e.identity == word || e.former_names.iter().any(|w| &**w == word))
            .map(|e| (&*e.identity, &e.signer))
    }
    pub fn finish(self) -> Images {
        Images {
            host: self.host,
            slots: self.slots,
            ceilings: self.ceilings,
            entries: self.entries,
            sugars: self.sugars,
            issued: self.issued,
        }
    }
    pub(crate) fn admit_described(
        &mut self,
        identity: &str,
        stamp_name: &[u8; 64],
        former_names: &[&str],
        signer: crate::admit::Signer,
        described: Described,
    ) -> Result<(), Refusal> {
        if let Some(refusal) = name_conflict(
            self.entries
                .iter()
                .map(|e| (&*e.identity, e.former_names.iter().map(|w| &**w))),
            identity,
            former_names,
        ) {
            return Err(refusal);
        }
        // Only compiled-in images may resolve references offline before dropped-in code may touch secrets.
        if described.resolves_offline() && !signer.may_resolve_offline() {
            tracing::warn!(
                plugin = identity,
                "a dropped-in secret image states D_RESOLVES_OFFLINE, which only an image compiled into this binary may state: refused"
            );
            return Err(Refusal {
                code: RefusalCode::DescribeInvalid,
                field: "describe.resolves_offline",
                plugin: Some(Box::from(identity)),
                have: format!("D_RESOLVES_OFFLINE stated by the dropped-in image `{identity}`"),
                want: "D_RESOLVES_OFFLINE only from an image compiled into this binary".to_owned(),
                link: None,
            });
        }
        // At most one plane image may declare `D_LEGACY_CLASS` for unqualified legacy lanes.
        let legacy = |d: &Described| {
            d.kind == KindCode::Plane
                && d.items
                    .iter()
                    .any(|(t, _)| *t == busbar_plugin_sdk::plane::tag::D_LEGACY_CLASS)
        };
        if legacy(&described) {
            if let Some(first) = self.entries.iter().find(|e| legacy(&e.described)) {
                return Err(Refusal {
                    code: RefusalCode::DescribeInvalid,
                    field: "describe.legacy_class",
                    plugin: Some(Box::from(identity)),
                    have: format!(
                        "D_LEGACY_CLASS, already declared by the admitted plane `{}`",
                        first.identity
                    ),
                    want: "D_LEGACY_CLASS from at most one admitted plane image".to_owned(),
                    link: None,
                });
            }
        }
        let bodies: Vec<&[u8]> = described
            .items
            .iter()
            .filter(|(t, _)| *t == tag::D_ERRORS)
            .map(|(_, b)| b.as_slice())
            .collect();
        let errors: &'static ErrorBook =
            match decode_errors(&bodies, || crate::scan::error_identity(stamp_name)) {
                Some(ErrorBook::None) => &ErrorBook::None,
                Some(book) => Box::leak(Box::new(book)),
                None => &ErrorBook::Refused,
            };
        let declared: Vec<(u64, u64)> = described
            .items
            .iter()
            .filter(|(t, _)| *t == tag::D_CEILING)
            .filter_map(|(t, b)| {
                let rec = busbar_plugin_sdk::records::Rec { tag: *t, body: b };
                rec.pod::<CeilingRec>().ok().map(|c| (c.method, c.micros))
            })
            .collect();
        let blocking = described.kind == KindCode::Store
            && described.facts & busbar_plugin_sdk::kinds::store::store::F_BLOCKING_FILE != 0;
        let row = crate::watchdog::ceiling_row(&declared, blocking).map_err(|have| Refusal {
            code: RefusalCode::DescribeInvalid,
            field: "describe.ceiling",
            plugin: Some(Box::from(identity)),
            have,
            want: "one CeilingRec per kind method bit 0..=55 or CEIL_OPEN".to_owned(),
            link: None,
        })?;
        for clamp in &row.clamped {
            tracing::warn!(
                plugin = identity,
                entry = clamp.entry,
                declared_us = clamp.declared,
                clamped_us = clamp.clamped,
                "plugin ceiling clamped into its range"
            );
        }
        self.entries.push(ImageEntry {
            identity: Arc::from(identity),
            former_names: former_names.iter().map(|w| Box::from(*w)).collect(),
            signer,
            described,
            errors,
            ceilings: row.row,
            header: None,
            image: None,
            additions: busbar_plugin_sdk::versions::Additions::NONE,
        });
        Ok(())
    }

    /// Describe an admitted image once, enforce name/ceiling/statement checks, and register its error book.
    /// Malformed `D_ERRORS` admits the image with `ErrorBook::Refused` rather than failing boot.
    pub fn admit(&mut self, admitted: Admitted) -> Result<(), Refusal> {
        let identity = admitted.identity().to_owned();
        let (header, kind) = (admitted.plugin(), admitted.kind());
        let host = self.host;
        let (described, kind_items) =
            describe_with(&self.slots, self.ceilings.max_out, &identity, kind, |out| {
                header.describe(host, out)
            })?;
        // Verify the signed manifest Statement matches the image's own describe bytes.
        if let Some(stated) = admitted.statement() {
            let own =
                crate::native_statement::render(&admitted.stamp, &described).map_err(|why| {
                    Refusal::new(
                        RefusalCode::ManifestMismatch,
                        "manifest.statement",
                        why,
                        "the image's own native Statement rendering",
                    )
                    .named(&identity)
                })?;
            if own != stated {
                return Err(Refusal::new(
                    RefusalCode::ManifestMismatch,
                    "manifest.statement",
                    "a rendering that differs from the image's describe",
                    "the image's own native Statement rendering",
                )
                .named(&identity));
            }
        }
        let former: Vec<&str> = header
            .former_names()
            .split(',')
            .filter(|w| !w.is_empty())
            .collect();
        self.admit_described(
            &identity,
            &admitted.stamp.name,
            &former,
            admitted.signer().clone(),
            described,
        )?;
        if let Some(entry) = self.entries.last_mut() {
            if let Some(sha256) = admitted.sha256() {
                crate::cold::rows::record_declared(sha256, &entry.described);
            }
            entry.header = Some(header);
            entry.image = Some(Arc::clone(&admitted.image));
            entry.additions = admitted.additions();
        }
        self.sugars.extend(kind_items.sugars);
        self.issued.extend(kind_items.issued);
        Ok(())
    }
}
impl Images {
    pub fn identities(&self) -> impl Iterator<Item = &str> {
        self.entries.iter().map(|entry| entry.identity.as_ref())
    }
    pub fn names(&self, identity: &str) -> Vec<&str> {
        self.entries
            .iter()
            .find(|entry| entry.identity.as_ref() == identity)
            .map(|entry| {
                std::iter::once(entry.identity.as_ref())
                    .chain(entry.former_names.iter().map(|name| name.as_ref()))
                    .collect()
            })
            .unwrap_or_default()
    }
    /// Create an independent candidate sharing the admitted image leases, never mutating this snapshot.
    pub fn extend(&self) -> ImagesBuilder {
        ImagesBuilder {
            host: self.host,
            slots: Arc::clone(&self.slots),
            ceilings: self.ceilings.clone(),
            entries: self.entries.clone(),
            sugars: self.sugars.clone(),
            issued: self.issued.clone(),
        }
    }
    /// Declared secret shorthands across all admitted secret plugins in admission order.
    pub fn sugars(&self) -> &[SugarDecl] {
        &self.sugars
    }

    /// Declared outbound styles per admitted auth image in admission order.
    pub fn outbound_styles(&self) -> Vec<(&str, Vec<&str>)> {
        self.texts(
            KindCode::Auth,
            busbar_plugin_sdk::auth::tag::D_OUTBOUND_STYLE,
        )
    }

    /// JSON Schema for an auth image's outbound style binding settings, if declared.
    pub fn style_schema(&self, identity: &str, style: &str) -> Option<&str> {
        let entry = self
            .entries
            .iter()
            .find(|e| e.described.kind == KindCode::Auth && &*e.identity == identity)?;
        entry
            .described
            .items
            .iter()
            .filter(|(t, _)| *t == busbar_plugin_sdk::auth::tag::D_STYLE_SCHEMA)
            .filter_map(|(_, b)| crate::chains::style_schema_of(b))
            .find_map(|(word, schema)| (word == style).then_some(schema))
    }

    /// `D_STYLE_FLAGS` bitmask declared by an auth image for `style`, or 0 if absent.
    pub fn style_flags(&self, identity: &str, style: &str) -> u64 {
        let Some(entry) = self
            .entries
            .iter()
            .find(|e| e.described.kind == KindCode::Auth && &*e.identity == identity)
        else {
            return 0;
        };
        entry
            .described
            .items
            .iter()
            .filter(|(t, _)| *t == busbar_plugin_sdk::auth::tag::D_STYLE_FLAGS)
            .find_map(|(t, b)| {
                let rec = busbar_plugin_sdk::records::Rec { tag: *t, body: b };
                let (mask, word) = rec.pod_tail::<busbar_plugin_sdk::records::MaskRec>().ok()?;
                (word == style.as_bytes()).then_some(mask.mask)
            })
            .unwrap_or(0)
            & challenge_known(entry)
    }

    /// Identities of admitted first-party store images declaring `store::FB_EPHEMERAL`.
    pub fn ephemeral_stores(&self) -> Vec<&str> {
        self.entries
            .iter()
            .filter(|e| {
                e.signer.first_party()
                    && e.described.kind == KindCode::Store
                    && e.described.facts & busbar_plugin_sdk::kinds::store::store::FB_EPHEMERAL != 0
            })
            .map(|e| &*e.identity)
            .collect()
    }

    /// Declared `(issued_kind, IssuedShape)` pairs across admitted auth images.
    pub fn issued_shapes(&self) -> Vec<(&str /* issued kind */, IssuedShape)> {
        self.issued
            .iter()
            .map(|(kind, shape)| (&**kind, shape.clone()))
            .collect()
    }

    pub(crate) fn resolve_module(
        &self,
        module: &str,
    ) -> Option<(&str, &'static ErrorBook, &[u32; 64])> {
        let hit = self
            .entries
            .iter()
            .find(|e| &*e.identity == module)
            .or_else(|| {
                self.entries
                    .iter()
                    .find(|e| e.former_names.iter().any(|w| &**w == module))
            })?;
        Some((&hit.identity, hit.errors, &hit.ceilings))
    }

    /// Resolve a configured `module` name (identity or `former_names`) to its canonical identity.
    pub fn identity_of(&self, module: &str) -> Option<String> {
        self.resolve_module(module)
            .map(|(identity, _, _)| identity.to_owned())
    }

    /// Signer provenance for `identity`, if admitted.
    pub fn signer(&self, identity: &str) -> Option<&crate::admit::Signer> {
        self.entries
            .iter()
            .find(|e| &*e.identity == identity)
            .map(|e| &e.signer)
    }

    /// Returns `true` if `identity` is compiled into this binary (false if unknown).
    pub fn linked(&self, identity: &str) -> bool {
        self.signer(identity)
            .is_some_and(crate::admit::Signer::compiled_in)
    }

    /// Returns `true` if `identity` is compiled in or verified against an embedded release key (fail closed).
    pub fn first_party(&self, identity: &str) -> bool {
        self.signer(identity)
            .is_some_and(crate::admit::Signer::first_party)
    }

    /// Returns `true` if `identity` is compiled in or verified `Trusted` (never `Allowed`).
    pub fn trusted(&self, identity: &str) -> bool {
        self.signer(identity)
            .is_some_and(crate::admit::Signer::trusted)
    }

    /// Returns `true` if `identity`'s signer may supply operator-trusted private-reach endpoints.
    pub fn may_name_operator_reach(&self, identity: &str) -> bool {
        self.entries
            .iter()
            .find(|e| &*e.identity == identity)
            .is_some_and(|entry| entry.signer.may_name_operator_reach())
    }

    /// Plugin describe facts for admin/health (never shown to another plugin).
    pub fn described(&self, identity: &str) -> Option<Described> {
        self.entries
            .iter()
            .find(|e| &*e.identity == identity)
            .map(|e| e.described.clone())
    }

    fn texts(&self, kind: KindCode, tag: u16) -> Vec<(&str, Vec<&str>)> {
        self.entries
            .iter()
            .filter(|e| e.described.kind == kind)
            .map(|e| {
                let words = e
                    .described
                    .items
                    .iter()
                    .filter(|(t, _)| *t == tag)
                    .filter_map(|(_, b)| core::str::from_utf8(b).ok())
                    .collect();
                (&*e.identity, words)
            })
            .collect()
    }
}

pub struct Registry {
    pub(crate) reservation_owner: Arc<()>,
    pub(crate) host: &'static Host,
    pub(crate) binder: Arc<dyn ConfigBinder>,
    pub(crate) ceilings: Ceilings,
    pub(crate) slots: Arc<SlotTable>,
    pub(crate) images: Images,
    pub(crate) ids: Arc<crate::process::InstanceIds>,
    applied: Mutex<HashMap<(KindCode, Box<str>), Applied>>,
    /// Held across one `reconfigure`, so concurrent pushes merge and version in turn.
    reconfiguring: tokio::sync::Mutex<()>,
    settled: Mutex<HashMap<Box<str>, Settled>>,
    legacy: Mutex<HashMap<Box<str>, Vec<Box<str>>>>,
    /// Per-generation breaker config source; isolates candidate leases until published.
    breaker_cfgs: OnceLock<BreakerCfgs>,
    ledger: Option<busbar_ports::ledger::LedgerTx>,
}

#[derive(Clone)]
pub(crate) struct ImageEntry {
    pub(crate) identity: Arc<str>,
    former_names: Vec<Box<str>>,
    signer: crate::admit::Signer,
    pub(crate) described: Described,
    pub(crate) errors: &'static ErrorBook,
    pub(crate) ceilings: [u32; 64],
    pub(crate) header: Option<busbar_plugin_sdk::ffi::image::Admitted>,
    pub(crate) image: Option<Arc<Image>>,
    pub(crate) additions: busbar_plugin_sdk::versions::Additions,
}

/// Mask `STYLE_CHALLENGE` out for auth images compiled below auth revision 2.
fn challenge_known(entry: &ImageEntry) -> u64 {
    if entry.additions.revision() >= busbar_plugin_sdk::auth::STYLE_CHALLENGE_SINCE {
        u64::MAX
    } else {
        !busbar_plugin_sdk::auth::STYLE_CHALLENGE
    }
}

/// Factory producing a kernel seal for each opened store adapter.
pub type StoreSeal =
    Arc<dyn Fn() -> Box<dyn busbar_contract::plugin::KernelSeal + Send + Sync> + Send + Sync>;

#[derive(Clone)]
struct Applied {
    refs: Arc<dyn RefSource>,
    opener: crate::reopen::Reopen,
    identity: Box<str>,
    config: SecureVec,
    limits: InstanceLimits,
    public_url: Option<String>,
    caller_upstreams: Vec<Box<str>>,
    token_exchange_upstreams: Vec<Box<str>>,
    route_auth: Option<json::Value>,
    expected_units: Option<std::collections::BTreeMap<String, f64>>,
    private_reach: Box<[busbar_ports::binder::ReachOrigin]>,
    version: u64,
}

/// One non-reusable runtime identity and slot, reserved before building the directory.
/// Its private fields prevent callers manufacturing instance authority.
pub struct PreparedInstance {
    pub(crate) owner: Arc<()>,
    pub(crate) spec: OwnedSpec,
    pub(crate) id: u64,
    pub(crate) kind: KindCode,
    pub(crate) lease: SlotLease,
}
impl PreparedInstance {
    pub fn id(&self) -> u64 {
        self.id
    }
    pub fn slot(&self) -> u32 {
        self.lease.slot()
    }
    pub fn kind(&self) -> KindCode {
        self.kind
    }
    pub fn name(&self) -> &str {
        self.spec.name()
    }
    pub fn identity(&self) -> &str {
        self.spec.identity()
    }
    pub fn spec(&self) -> InstanceSpec<'_> {
        self.spec.spec()
    }
}

/// Host-determined purpose of an instance open (never inferred from plugin data).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenPurpose {
    Canonical,
    ConvertUnstamped,
}

pub struct InstanceSpec<'a> {
    pub purpose: OpenPurpose,
    /// One Store-open recovery verdict. Never copied to Applied or a serving/reopen context.
    pub store_migration: Option<Arc<busbar_plugin_sdk::host_side::entry::StoreMigrationAdmission>>,
    pub identity: &'a str,
    pub name: &'a str,
    pub config_json: &'a [u8],
    pub limits: InstanceLimits,
    /// Top-level `public_url`, injected only at a plane's `D_PUBLIC_URL_PATH`.
    pub public_url: Option<&'a str>,
    /// Sorted caller-mode upstream names injected at a plane's `D_CALLER_UPSTREAMS_PATH`.
    pub caller_upstreams: &'a [Box<str>],
    /// Sorted own-mode scoped token-exchange upstream names.
    pub token_exchange_upstreams: &'a [Box<str>],
    /// Route auth facts injected at a plane's `D_ROUTE_AUTH_PATH`.
    pub route_auth: Option<&'a json::Value>,
    /// Per-request expected ledger units (`<plane>.expected_units`); never written into plugin settings.
    pub expected_units: Option<&'a std::collections::BTreeMap<String, f64>>,
    /// Core-owned `private_reach` origins; validated against declared CHECK endpoints before binding.
    pub private_reach: &'a [busbar_ports::binder::ReachOrigin],
}

#[derive(Clone)]
pub struct Ceilings {
    pub max_out: usize,
    pub max_out_store: usize,
    /// Plane output ceiling matching `limits.request_body_max_bytes`.
    pub max_out_plane: usize,
    pub sync_ceiling_us: u32,
    pub poll_ceiling_us: u32,
    pub cold_ceiling_us: u32,
    pub max_steps: u32,
}

impl Ceilings {
    pub const DEFAULT: Ceilings = Ceilings {
        max_out: 1 << 20,
        max_out_store: 16 << 20,
        max_out_plane: busbar_contract::transport::registry::DEFAULT_REQUEST_BODY_MAX_BYTES,
        sync_ceiling_us: 50_000,
        poll_ceiling_us: 2_000_000,
        cold_ceiling_us: 5_000_000,
        max_steps: 10_000,
    };
}

impl Registry {
    pub fn new(
        images: Images,
        binder: Arc<dyn ConfigBinder>,
        ids: Arc<crate::process::InstanceIds>,
    ) -> Self {
        Registry {
            reservation_owner: Arc::new(()),
            host: images.host,
            binder,
            ceilings: images.ceilings.clone(),
            slots: Arc::clone(&images.slots),
            images,
            ids,
            applied: Mutex::new(HashMap::new()),
            reconfiguring: tokio::sync::Mutex::new(()),
            settled: Mutex::new(HashMap::new()),
            legacy: Mutex::new(HashMap::new()),
            breaker_cfgs: OnceLock::new(),
            ledger: None,
        }
    }

    /// Every ledger door this registry makes from here on sends its rows to core down `ledger`.
    #[must_use]
    pub fn with_ledger(mut self, ledger: busbar_ports::ledger::LedgerTx) -> Self {
        self.ledger = Some(ledger);
        self
    }

    /// The configured `limits.request_body_max_bytes` as every plane's output ceiling (D_MAX_OUT is clamped at it).
    #[must_use]
    pub fn with_plane_max_out(mut self, bytes: usize) -> Self {
        self.ceilings.max_out_plane = bytes;
        self
    }

    /// Set this registry's per-generation breaker config source (set once; returns `false` if already set).
    pub fn set_breaker_cfgs(&self, cfgs: BreakerCfgs) -> bool {
        self.breaker_cfgs.set(cfgs).is_ok()
    }

    /// Reserve before S7; dropping a failed candidate never returns its process ID.
    pub fn reserve(&self, spec: &InstanceSpec<'_>) -> Result<PreparedInstance, OpenError> {
        let entry = self.entry_of(spec.identity).ok_or_else(|| {
            OpenError::Unknown(format!(
                "{}: no admitted plugin answers to module {}",
                spec.name, spec.identity
            ))
        })?;
        let id = self.ids.next()?;
        let kind = entry.described.kind;
        let lease = self.slots.alloc_with(
            SlotRecord {
                kind,
                name: Arc::from(spec.name),
                scrub: Arc::new(Scrub::new()),
                errors: entry.errors,
                undeclared_warned: AtomicBool::new(false),
            },
            &entry.ceilings,
            self.breaker_cfgs.get(),
        );
        // Lease stays image-owned until `SlotLease::adopt` hands it to the opened instance.
        lease.own_by_image();
        Ok(PreparedInstance {
            owner: Arc::clone(&self.reservation_owner),
            spec: OwnedSpec::new(spec),
            id,
            kind,
            lease,
        })
    }

    /// Scrub set for the instance currently leasing `slot`, if live.
    pub fn scrub_of(&self, slot: u32) -> Option<Arc<Scrub>> {
        self.slots.scrub_of(slot)
    }

    fn check_settles(&self, module: &str) -> bool {
        self.images
            .entries
            .iter()
            .find(|e| &*e.identity == module)
            .and_then(|e| e.described.formats())
            .is_some_and(|f| f.flags & busbar_plugin_sdk::records::FMT_CHECK_SETTLES != 0)
    }

    pub(crate) fn narrates(&self, module: &str) -> bool {
        self.images
            .entries
            .iter()
            .find(|e| &*e.identity == module)
            .and_then(|e| e.described.formats())
            .is_some_and(|f| f.flags & busbar_plugin_sdk::records::FMT_NARRATES != 0)
    }

    pub(crate) fn resolve_module(
        &self,
        module: &str,
    ) -> Option<(&str, &'static ErrorBook, &[u32; 64])> {
        self.images.resolve_module(module)
    }

    pub(crate) fn keep_settled(&self, name: &str, settled: Settled) {
        self.settled
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(Box::from(name), settled);
    }

    pub(crate) fn judge_check_answer(
        &self,
        s: &InstanceSpec<'_>,
        answer: &[u8],
    ) -> Result<Vec<DeclaredEndpoint>, OpenError> {
        let declared = decode_endpoints(answer, s.name)?;
        let module = self
            .resolve_module(s.identity)
            .map_or(s.identity, |(identity, _, _)| identity);
        if !self.check_settles(module) {
            refuse_unstated_settles(answer, s.name)?;
        }
        if !self.narrates(module) {
            refuse_unstated_narration(answer, s.name)?;
        }
        judge_endpoints(s.name, module, s.limits.accept, &declared)?;
        judge_private_reach(s.name, module, s.private_reach, &declared)?;
        Ok(declared)
    }

    /// Declared secret shorthands across all admitted secret plugins in admission order.
    pub fn sugars(&self) -> &[SugarDecl] {
        &self.images.sugars
    }

    /// Declared outbound styles per admitted auth image in admission order.
    pub fn outbound_styles(&self) -> Vec<(&str, Vec<&str>)> {
        self.images.outbound_styles()
    }

    pub fn style_schema(&self, identity: &str, style: &str) -> Option<&str> {
        self.images.style_schema(identity, style)
    }

    /// `D_STYLE_FLAGS` bitmask declared by an auth image for `style`, or 0 if absent.
    pub fn style_flags(&self, identity: &str, style: &str) -> u64 {
        self.images.style_flags(identity, style)
    }

    /// Identities of admitted first-party store images declaring `store::FB_EPHEMERAL`.
    pub fn ephemeral_stores(&self) -> Vec<&str> {
        self.images.ephemeral_stores()
    }

    /// Declared `(issued_kind, IssuedShape)` pairs across admitted auth images.
    pub fn issued_shapes(&self) -> Vec<(&str /* issued kind */, IssuedShape)> {
        self.images.issued_shapes()
    }

    /// Bind config, open a store plugin instance, and wrap it in a `StoreHandle`.
    /// Any failure after bind unbinds the instance id.
    pub fn open_store<N: Needs>(
        &self,
        s: &InstanceSpec<'_>,
        needs: &Arc<N>,
        refs: &Arc<dyn RefSource>,
        seal: StoreSeal,
    ) -> BoxFut<'_, Result<StoreHandle, OpenError>> {
        match self.reserve(s) {
            Ok(prepared) => self.open_store_reserved(prepared, needs, refs, seal),
            Err(error) => Box::pin(async move { Err(error) }),
        }
    }

    pub fn open_store_reserved<N: Needs>(
        &self,
        prepared: PreparedInstance,
        needs: &Arc<N>,
        refs: &Arc<dyn RefSource>,
        seal: StoreSeal,
    ) -> BoxFut<'_, Result<StoreHandle, OpenError>> {
        let owned = OwnedSpec::new(&prepared.spec());
        let needs = Arc::clone(needs);
        let refs = Arc::clone(refs);
        Box::pin(async move {
            let spec = owned.spec();
            let opened = self
                .open_reserved_instance::<k::Store, N>(prepared, &needs, &*refs)
                .await?;
            let metrics = metric_sink(KindCode::Store, spec.name, &opened.described.metrics)?;
            let ledger = self.ledger_door(KindCode::Store, spec.name, &opened.described);
            let proxy = crate::call::kinds::store::Proxy::bind(opened.instance)
                .ok_or_else(not_this_kind)?;
            let blocking = proxy.instance().facts
                & busbar_plugin_sdk::kinds::store::store::F_BLOCKING_FILE
                != 0;
            let runtime = tokio::runtime::Handle::current();
            let adapter_needs = Arc::clone(&needs);
            let adapter_seal = seal();
            let build = move || {
                crate::adapters::store::StoreAdapter::new_recording(
                    proxy,
                    adapter_needs,
                    &runtime,
                    adapter_seal,
                    metrics,
                    ledger,
                    opened.errors,
                )
            };
            let adapter = if blocking {
                tokio::task::spawn_blocking(build).await.map_err(|_| {
                    OpenError::Call(CallError::Fault(
                        busbar_plugin_sdk::fail::FaultReason::Panic,
                    ))
                })??
            } else {
                build()?
            };
            if let Some((slot, epoch, prober)) = adapter.prober() {
                self.slots.register_store_prober(slot, epoch, prober);
            }
            self.remember(
                &spec,
                KindCode::Store,
                &needs,
                &refs,
                Some(Arc::clone(&seal)),
            );
            Ok(StoreHandle {
                backend: Arc::new(adapter),
            })
        })
    }

    pub fn open_secret<N: Needs>(
        &self,
        s: &InstanceSpec<'_>,
        needs: &Arc<N>,
        refs: &Arc<dyn RefSource>,
    ) -> BoxFut<'_, Result<Arc<dyn SecretPort>, OpenError>> {
        match self.reserve(s) {
            Ok(prepared) => self.open_secret_reserved(prepared, needs, refs),
            Err(error) => Box::pin(async move { Err(error) }),
        }
    }

    pub fn open_secret_reserved<N: Needs>(
        &self,
        prepared: PreparedInstance,
        needs: &Arc<N>,
        refs: &Arc<dyn RefSource>,
    ) -> BoxFut<'_, Result<Arc<dyn SecretPort>, OpenError>> {
        let owned = OwnedSpec::new(&prepared.spec());
        let needs = Arc::clone(needs);
        let refs = Arc::clone(refs);
        Box::pin(async move {
            let spec = owned.spec();
            let opened = self
                .open_reserved_instance::<k::Secret, N>(prepared, &needs, &*refs)
                .await?;
            let metrics = metric_sink(KindCode::Secret, spec.name, &opened.described.metrics)?;
            let ledger = self.ledger_door(KindCode::Secret, spec.name, &opened.described);
            let proxy = crate::call::kinds::secret::Proxy::bind(opened.instance)
                .ok_or_else(not_this_kind)?;
            self.remember(&spec, KindCode::Secret, &needs, &refs, None);
            let port: Arc<dyn SecretPort> = Arc::new(
                crate::adapters::secret::SecretAdapter::new(
                    proxy,
                    Arc::clone(&needs),
                    opened.errors,
                )
                .recording(metrics)
                .ledgering(ledger),
            );
            Ok(port)
        })
    }

    pub fn open_auth<N: Needs>(
        &self,
        s: &InstanceSpec<'_>,
        needs: &Arc<N>,
        refs: &Arc<dyn RefSource>,
    ) -> BoxFut<'_, Result<Arc<dyn AuthPort>, OpenError>> {
        match self.reserve(s) {
            Ok(prepared) => self.open_auth_reserved(prepared, needs, refs),
            Err(error) => Box::pin(async move { Err(error) }),
        }
    }

    pub fn open_auth_reserved<N: Needs>(
        &self,
        prepared: PreparedInstance,
        needs: &Arc<N>,
        refs: &Arc<dyn RefSource>,
    ) -> BoxFut<'_, Result<Arc<dyn AuthPort>, OpenError>> {
        let opened = self.open_auth_reserved_with_metadata(prepared, needs, refs);
        Box::pin(async move { opened.await.map(|opened| opened.port) })
    }

    pub fn open_auth_reserved_with_metadata<N: Needs>(
        &self,
        prepared: PreparedInstance,
        needs: &Arc<N>,
        refs: &Arc<dyn RefSource>,
    ) -> BoxFut<'_, Result<AuthOpening, OpenError>> {
        let owned = OwnedSpec::new(&prepared.spec());
        let needs = Arc::clone(needs);
        let refs = Arc::clone(refs);
        Box::pin(async move {
            let spec = owned.spec();
            let opened = self
                .open_reserved_instance::<k::Auth, N>(prepared, &needs, &*refs)
                .await?;
            let metrics = metric_sink(KindCode::Auth, spec.name, &opened.described.metrics)?;
            let ledger = self.ledger_door(KindCode::Auth, spec.name, &opened.described);
            let authorization =
                self.pin_authorization(&spec, &opened.described, &opened.answer.answer())?;
            let proxy =
                crate::call::kinds::auth::Proxy::bind(opened.instance).ok_or_else(not_this_kind)?;
            let limits = proxy.instance().limits;
            let methods = proxy.instance().methods;
            let frame = chains::frame(&opened.described.items);
            let adapter = crate::adapters::auth::AuthAdapter::new(
                proxy,
                Arc::clone(&needs),
                Records::new(&frame),
                opened.errors,
            )
            .map_err(|e| {
                OpenError::Call(CallError::Fault(
                    busbar_plugin_sdk::fail::FaultReason::BadRecords(e),
                ))
            })?;
            self.remember(&spec, KindCode::Auth, &needs, &refs, None);
            let port: Arc<dyn AuthPort> = Arc::new(adapter.recording(metrics).ledgering(ledger));
            Ok(AuthOpening {
                port,
                limits,
                methods,
                authorization,
            })
        })
    }

    pub fn open_hook<N: Needs>(
        &self,
        s: &InstanceSpec<'_>,
        needs: &Arc<N>,
        refs: &Arc<dyn RefSource>,
    ) -> BoxFut<'_, Result<Arc<dyn HookPort>, OpenError>> {
        match self.reserve(s) {
            Ok(prepared) => self.open_hook_reserved(prepared, needs, refs),
            Err(error) => Box::pin(async move { Err(error) }),
        }
    }

    pub fn open_hook_reserved<N: Needs>(
        &self,
        prepared: PreparedInstance,
        needs: &Arc<N>,
        refs: &Arc<dyn RefSource>,
    ) -> BoxFut<'_, Result<Arc<dyn HookPort>, OpenError>> {
        let opened = self.open_hook_reserved_with_limits(prepared, needs, refs);
        Box::pin(async move { opened.await.map(|(port, _)| port) })
    }

    /// The root freezes hook policy after open, including the instance's settled call limit.
    /// Return that immutable metadata with the port rather than a later registry lookup.
    pub fn open_hook_reserved_with_limits<N: Needs>(
        &self,
        prepared: PreparedInstance,
        needs: &Arc<N>,
        refs: &Arc<dyn RefSource>,
    ) -> BoxFut<'_, HookOpened> {
        let owned = OwnedSpec::new(&prepared.spec());
        let needs = Arc::clone(needs);
        let refs = Arc::clone(refs);
        Box::pin(async move {
            let spec = owned.spec();
            let opened = self
                .open_reserved_instance::<k::Hook, N>(prepared, &needs, &*refs)
                .await?;
            let proxy =
                crate::call::kinds::hook::Proxy::bind(opened.instance).ok_or_else(not_this_kind)?;
            let limits = proxy.instance().limits;
            let points = opened
                .described
                .items
                .iter()
                .find(|(t, _)| *t == busbar_plugin_sdk::hook::tag::D_POINTS)
                .and_then(|(t, b)| {
                    busbar_plugin_sdk::records::Rec { tag: *t, body: b }
                        .pod::<busbar_plugin_sdk::hook::Points>()
                        .ok()
                })
                .map_or(0, |p| p.mask);
            let metrics = metric_sink(KindCode::Hook, spec.name, &opened.described.metrics)?;
            let ledger = self.ledger_door(KindCode::Hook, spec.name, &opened.described);
            self.remember(&spec, KindCode::Hook, &needs, &refs, None);
            let port: Arc<dyn HookPort> = Arc::new(
                crate::adapters::hook::HookAdapter::new(
                    proxy,
                    Arc::clone(&needs),
                    points,
                    opened.errors,
                )
                .recording(metrics)
                .ledgering(ledger),
            );
            Ok((port, limits))
        })
    }

    pub fn open_export<N: Needs>(
        &self,
        s: &InstanceSpec<'_>,
        needs: &Arc<N>,
        refs: &Arc<dyn RefSource>,
    ) -> BoxFut<'_, Result<Arc<dyn ExportPort>, OpenError>> {
        match self.reserve(s) {
            Ok(prepared) => self.open_export_reserved(prepared, needs, refs),
            Err(error) => Box::pin(async move { Err(error) }),
        }
    }

    pub fn open_export_reserved<N: Needs>(
        &self,
        prepared: PreparedInstance,
        needs: &Arc<N>,
        refs: &Arc<dyn RefSource>,
    ) -> BoxFut<'_, Result<Arc<dyn ExportPort>, OpenError>> {
        let owned = OwnedSpec::new(&prepared.spec());
        let needs = Arc::clone(needs);
        let refs = Arc::clone(refs);
        Box::pin(async move {
            let spec = owned.spec();
            let opened = self
                .open_reserved_instance::<k::Export, N>(prepared, &needs, &*refs)
                .await?;
            let metrics = metric_sink(KindCode::Export, spec.name, &opened.described.metrics)?;
            let ledger = self.ledger_door(KindCode::Export, spec.name, &opened.described);
            let proxy = crate::call::kinds::export::Proxy::bind(Arc::clone(&opened.instance))
                .ok_or_else(not_this_kind)?;
            let frame = chains::frame(&opened.described.items);
            let describe = crate::adapters::export::decode_describe(
                Records::new(&frame),
                opened.described.methods,
                opened.described.facts,
            )
            .map_err(|e| {
                OpenError::Unknown(format!("{}: the export's describe: {:?}", spec.name, e))
            })?;
            let adapter = crate::adapters::export::ExportAdapter::open(
                proxy,
                Arc::clone(&needs),
                opened.errors,
                describe,
                opened.dests,
                &opened.answer.answer(),
            )
            .map_err(OpenError::Call)?;
            self.remember(&spec, KindCode::Export, &needs, &refs, None);
            let port: Arc<dyn ExportPort> = Arc::new(adapter.recording(metrics).ledgering(ledger));
            Ok(port)
        })
    }

    pub fn open_plane<N: Needs>(
        &self,
        s: &InstanceSpec<'_>,
        needs: &Arc<N>,
        refs: &Arc<dyn RefSource>,
    ) -> BoxFut<'_, Result<Arc<dyn PlanePort>, OpenError>> {
        match self.reserve(s) {
            Ok(prepared) => self.open_plane_reserved(prepared, needs, refs),
            Err(error) => Box::pin(async move { Err(error) }),
        }
    }

    pub fn open_plane_reserved<N: Needs>(
        &self,
        prepared: PreparedInstance,
        needs: &Arc<N>,
        refs: &Arc<dyn RefSource>,
    ) -> BoxFut<'_, Result<Arc<dyn PlanePort>, OpenError>> {
        let owned = OwnedSpec::new(&prepared.spec());
        let needs = Arc::clone(needs);
        let refs = Arc::clone(refs);
        Box::pin(async move {
            let spec = owned.spec();
            let opened = self
                .open_reserved_instance::<k::Plane, N>(prepared, &needs, &*refs)
                .await?;
            let proxy = crate::call::kinds::plane::Proxy::bind(opened.instance)
                .ok_or_else(not_this_kind)?;
            let frame = chains::frame(&opened.described.items);
            let mut describe = crate::adapters::plane::decode_describe(
                Records::new(&frame),
                opened.described.methods,
                opened.described.facts,
            )
            .map_err(|e| {
                OpenError::Unknown(format!("{}: the plane's describe: {}", spec.name, e.0))
            })?;
            if let Some(expected) = spec.expected_units {
                describe.usage_classes =
                    busbar_ports::plane::with_expected(&describe.usage_classes, expected)
                        .map_err(|why| OpenError::Unknown(format!("{}.{why}", spec.name)))?;
            }
            let additions = self
                .entry_of(spec.identity)
                .map_or(busbar_plugin_sdk::versions::Additions::NONE, |entry| {
                    entry.additions
                });
            if describe.single_ask && !additions.knows(busbar_plugin_sdk::plane::tag::D_SINGLE_ASK)
            {
                return Err(OpenError::Unknown(format!(
                    "{}: the plane's describe: describe.single_ask",
                    spec.name
                )));
            }
            let metrics = metric_sink(KindCode::Plane, spec.name, &opened.described.metrics)?;
            self.remember(&spec, KindCode::Plane, &needs, &refs, None);
            let port: Arc<dyn PlanePort> = Arc::new(
                crate::adapters::plane::PlaneAdapter::new(
                    proxy,
                    Arc::clone(&needs),
                    describe,
                    opened.errors,
                )
                .with_additions(additions)
                .recording(metrics),
            );
            Ok(port)
        })
    }

    pub fn open_transport<N: Needs>(
        &self,
        s: &InstanceSpec<'_>,
        needs: &Arc<N>,
        refs: &Arc<dyn RefSource>,
    ) -> BoxFut<'_, Result<Arc<dyn TransportPort>, OpenError>> {
        match self.reserve(s) {
            Ok(prepared) => self.open_transport_reserved(prepared, needs, refs),
            Err(error) => Box::pin(async move { Err(error) }),
        }
    }

    pub fn open_transport_reserved<N: Needs>(
        &self,
        prepared: PreparedInstance,
        needs: &Arc<N>,
        refs: &Arc<dyn RefSource>,
    ) -> BoxFut<'_, Result<Arc<dyn TransportPort>, OpenError>> {
        let owned = OwnedSpec::new(&prepared.spec());
        let needs = Arc::clone(needs);
        let refs = Arc::clone(refs);
        Box::pin(async move {
            let spec = owned.spec();
            let opened = self
                .open_reserved_instance::<k::Transport, N>(prepared, &needs, &*refs)
                .await?;
            let metrics = metric_sink(KindCode::Transport, spec.name, &opened.described.metrics)?;
            let ledger = self.ledger_door(KindCode::Transport, spec.name, &opened.described);
            let proxy = crate::call::kinds::transport::Proxy::bind(opened.instance)
                .ok_or_else(not_this_kind)?;
            let protocols: Box<[Box<str>]> = opened
                .described
                .items
                .iter()
                .filter(|(t, _)| *t == busbar_plugin_sdk::transport::tag::D_PROTOCOL)
                .filter_map(|(_, b)| core::str::from_utf8(b).ok())
                .map(Box::from)
                .collect();
            let listener_slots = busbar_ports::codec::transport::decode_listener_slots(
                opened.described.facts,
                opened
                    .described
                    .items
                    .iter()
                    .map(|(tag, body)| (*tag, body.as_slice())),
            )
            .map_err(|_| {
                OpenError::Unknown(format!("{}: invalid initial listener slots", spec.name))
            })?;
            let declares = busbar_ports::codec::transport::decode_declares(
                opened
                    .described
                    .items
                    .iter()
                    .map(|(tag, body)| (*tag, body.as_slice())),
            )
            .map_err(|_| {
                OpenError::Unknown(format!("{}: invalid transport declarations", spec.name))
            })?;
            let adapter = crate::adapters::transport::TransportAdapter::open_recording(
                proxy,
                opened.errors,
                protocols,
                listener_slots,
                metrics,
                ledger,
            )
            .map_err(crate::answer::open_error)?
            .with_declares(declares);
            self.remember(&spec, KindCode::Transport, &needs, &refs, None);
            let port: Arc<dyn TransportPort> = Arc::new(adapter);
            Ok(port)
        })
    }

    /// Run a dry-run `check` open (`--validate` / admin config check).
    pub fn check(&self, s: &InstanceSpec<'_>) -> BoxFut<'_, Result<(), OpenError>> {
        let endpoints = self.check_endpoints(s);
        Box::pin(async move { endpoints.await.map(drop) })
    }

    /// Run a dry-run `check` open and return validated declared `ENDPOINT` records.
    pub fn check_endpoints(
        &self,
        s: &InstanceSpec<'_>,
    ) -> BoxFut<'_, Result<Vec<DeclaredEndpoint>, OpenError>> {
        self.check_endpoints_as(
            s,
            &(Arc::new(chains::DeniedRefs) as Arc<dyn RefSource>),
            chains::Unresolved::Defer,
        )
    }

    pub fn check_endpoints_with_refs(
        &self,
        s: &InstanceSpec<'_>,
        refs: &Arc<dyn RefSource>,
    ) -> BoxFut<'_, Result<Vec<DeclaredEndpoint>, OpenError>> {
        self.check_endpoints_as(s, refs, chains::Unresolved::Refuse)
    }

    fn check_endpoints_as(
        &self,
        s: &InstanceSpec<'_>,
        refs: &Arc<dyn RefSource>,
        unresolved: chains::Unresolved,
    ) -> BoxFut<'_, Result<Vec<DeclaredEndpoint>, OpenError>> {
        let refs = Arc::clone(refs);
        let owned = OwnedSpec::new(s);
        Box::pin(async move {
            let spec = owned.spec();
            // Refuse stores without `FB_ATOMIC_COMMIT` before dry-run so `--validate` matches `open`.
            if let Some(e) = self
                .entry_of(spec.identity)
                .filter(|e| e.described.kind == KindCode::Store)
            {
                crate::adapters::store::atomic_commit(e.described.facts, spec.name, &e.identity)?;
            }
            match self.entry_of(spec.identity).map(|e| e.described.kind) {
                Some(KindCode::Store) => self.dry_run::<k::Store>(&spec, &*refs, unresolved).await,
                Some(KindCode::Secret) => {
                    self.dry_run::<k::Secret>(&spec, &*refs, unresolved).await
                }
                Some(KindCode::Auth) => self.dry_run::<k::Auth>(&spec, &*refs, unresolved).await,
                Some(KindCode::Hook) => self.dry_run::<k::Hook>(&spec, &*refs, unresolved).await,
                Some(KindCode::Export) => {
                    self.dry_run::<k::Export>(&spec, &*refs, unresolved).await
                }
                Some(KindCode::Plane) => self.dry_run::<k::Plane>(&spec, &*refs, unresolved).await,
                Some(KindCode::Transport) => {
                    self.dry_run::<k::Transport>(&spec, &*refs, unresolved)
                        .await
                }
                None => Err(OpenError::Unknown(format!(
                    "{}: no admitted plugin answers to module {}",
                    spec.name, spec.identity
                ))),
            }
        })
    }

    /// Run pre-open `narrate` for a plane declaring `FMT_NARRATES` (stripping URL userinfo first).
    pub fn narrate<'a>(
        &'a self,
        s: &InstanceSpec<'_>,
        lanes: &'a [busbar_plugin_sdk::plugin::Lane<'a>],
    ) -> BoxFut<'a, Result<Vec<BootLine>, OpenError>> {
        let owned = OwnedSpec::new(s);
        Box::pin(async move {
            let spec = owned.spec();
            match self.entry_of(spec.identity).map(|e| e.described.kind) {
                Some(KindCode::Plane) => {
                    self.narrate_plane::<k::Plane>(&spec, &chains::DeniedRefs, lanes)
                        .await
                }
                Some(kind) => Err(OpenError::Unknown(format!(
                    "{}: module {} is a {kind:?} plugin; only a plane narrates",
                    spec.name, spec.identity
                ))),
                None => Err(OpenError::Unknown(format!(
                    "{}: no admitted plugin answers to module {}",
                    spec.name, spec.identity
                ))),
            }
        })
    }

    /// Returns `true` if `identity` (or a former name) declares `D_JUDGE_CREDENTIAL` for `style`.
    pub fn judges_credential(&self, identity: &str, style: &str) -> bool {
        self.entry_of(identity).is_some_and(|e| {
            e.described.kind == KindCode::Auth
                && e.described.items.iter().any(|(t, b)| {
                    *t == busbar_plugin_sdk::auth::tag::D_JUDGE_CREDENTIAL && b == style.as_bytes()
                })
        })
    }

    /// Run config-time credential validation when `s.identity` declares `D_JUDGE_CREDENTIAL` for `style`.
    /// Returns `Ok(false)` if undeclared, `Ok(true)` if accepted, or `Err` on refusal.
    pub fn judge_credential(
        &self,
        s: &InstanceSpec<'_>,
        style: &str,
        refs: &Arc<dyn RefSource>,
    ) -> BoxFut<'_, Result<bool, OpenError>> {
        let judged = self.judges_credential(s.identity, style);
        let refs = Arc::clone(refs);
        let owned = OwnedSpec::new(s);
        Box::pin(async move {
            if !judged {
                return Ok(false);
            }
            let spec = owned.spec();
            self.dry_run_with::<k::Auth>(
                &spec,
                &*refs,
                chains::Secrets::Resolved,
                chains::Unresolved::Refuse,
            )
            .await
            .map(|_| true)
        })
    }

    /// Take the settled config emitted by the last `open_<kind>` for `name` (in operator form).
    pub fn take_settled(&self, name: &str) -> Option<Settled> {
        self.settled
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(name)
    }

    /// Record legacy `D_SECRET_PATH` pointers to pass as `"$migrated": {"legacy": [...]}` on the
    /// next converting open of `name`.
    pub fn mark_legacy(&self, name: &str, pointers: &[&str]) {
        self.legacy
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                Box::from(name),
                pointers.iter().map(|p| Box::from(*p)).collect(),
            );
    }

    pub(crate) fn take_legacy(&self, name: &str) -> Vec<Box<str>> {
        self.legacy
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(name)
            .unwrap_or_default()
    }

    /// Compute phased boot order: 2a store-dependency secrets (depth <= 4, cycle-checked),
    /// 2b store, 2c remaining instances by kind in config order.
    pub fn boot_plan(
        &self,
        instances: &[(KindCode, InstanceSpec<'_>)],
        sugars: &busbar_contract::secret_ref::Sugars,
    ) -> Result<BootPlan, OpenError> {
        self.boot_plan_with_core(instances, sugars, &[])
    }

    /// Like [`Self::boot_plan`], also scheduling `core_modules` secret instances in phase 2a.
    pub fn boot_plan_with_core(
        &self,
        instances: &[(KindCode, InstanceSpec<'_>)],
        sugars: &busbar_contract::secret_ref::Sugars,
        core_modules: &[&str],
    ) -> Result<BootPlan, OpenError> {
        let kinds: Vec<KindCode> = instances.iter().map(|(kind, _)| *kind).collect();
        let roots: Vec<usize> = core_modules
            .iter()
            .map(|module| {
                self.secret_index(module, instances, sugars).ok_or_else(|| {
                    OpenError::Unknown(format!(
                        "core secret reference names no configured instance '{module}'"
                    ))
                })
            })
            .collect::<Result<_, _>>()?;
        let mut deps = |at: usize| self.secret_deps(at, instances, sugars);
        let steps = chains::plan_order(&kinds, &roots, &mut deps)?;
        Ok(BootPlan { steps })
    }

    /// References have already been bound under this read's grammar; only the exact configured name routes.
    fn secret_index(
        &self,
        module: &str,
        instances: &[(KindCode, InstanceSpec<'_>)],
        _sugars: &busbar_contract::secret_ref::Sugars,
    ) -> Option<usize> {
        instances
            .iter()
            .position(|(kind, spec)| *kind == KindCode::Secret && spec.name == module)
    }

    /// Merge a desired-state JSON `patch` into `name`'s last applied config, `check` it, and open a
    /// replacement instance (ignoring pushes older than the last applied `version`).
    pub fn reconfigure(
        &self,
        kind: KindCode,
        name: &str,
        patch: &[u8],
        version: u64,
    ) -> BoxFut<'_, Result<Reconfigured, OpenError>> {
        let (name, patch) = (name.to_owned(), SecureVec::from(patch));
        Box::pin(async move {
            // One push at a time: the stored config and version hold from this read to the write below.
            let _turn = self.reconfiguring.lock().await;
            let stored = self
                .applied
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get(&(kind, Box::from(name.as_str())))
                .cloned();
            let Some(stored) = stored else {
                return Err(OpenError::Unknown(format!(
                    "{name}: no open {kind:?} instance by that name"
                )));
            };
            if version < stored.version {
                return Ok(Reconfigured::Stale);
            }
            let merged =
                chains::merge_patch(&stored.config, &patch).map_err(|text| OpenError::Config {
                    code: refused::R_CONFIG,
                    text: format!("{name}: {text}"),
                    error: None,
                })?;
            let spec = InstanceSpec {
                purpose: OpenPurpose::Canonical,
                store_migration: None,
                identity: &stored.identity,
                name: &name,
                config_json: &merged,
                limits: stored.limits,
                public_url: stored.public_url.as_deref(),
                caller_upstreams: &stored.caller_upstreams,
                token_exchange_upstreams: &stored.token_exchange_upstreams,
                route_auth: stored.route_auth.as_ref(),
                expected_units: stored.expected_units.as_ref(),
                private_reach: &stored.private_reach,
            };
            self.check_endpoints_with_refs(&spec, &stored.refs).await?;
            let port =
                crate::reopen::reopen(&stored.opener, self, OwnedSpec::new(&spec), kind).await?;
            if let Some(held) = self
                .applied
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .get_mut(&(kind, Box::from(name.as_str())))
            {
                held.version = version;
            }
            Ok(Reconfigured::Opened(port))
        })
    }

    pub(crate) fn entry_of(&self, module: &str) -> Option<&ImageEntry> {
        self.images
            .entries
            .iter()
            .find(|e| &*e.identity == module)
            .or_else(|| {
                self.images
                    .entries
                    .iter()
                    .find(|e| e.former_names.iter().any(|w| &**w == module))
            })
    }

    /// Resolve a configured `module` name (identity or `former_names`) to its canonical identity.
    pub fn identity_of(&self, module: &str) -> Option<String> {
        self.resolve_module(module)
            .map(|(identity, _, _)| identity.to_owned())
    }

    pub(crate) fn remember<N: Needs>(
        &self,
        s: &InstanceSpec<'_>,
        kind: KindCode,
        needs: &Arc<N>,
        refs: &Arc<dyn RefSource>,
        seal: Option<StoreSeal>,
    ) {
        let mut applied = self.applied.lock().unwrap_or_else(PoisonError::into_inner);
        let key = (kind, Box::from(s.name));
        let version = applied.get(&key).map_or(0, |a| a.version);
        applied.insert(
            key,
            Applied {
                refs: Arc::clone(refs),
                opener: crate::reopen::bound(Arc::clone(needs), Arc::clone(refs), seal),
                identity: Box::from(s.identity),
                config: SecureVec::from(s.config_json),
                limits: s.limits,
                public_url: s.public_url.map(str::to_owned),
                caller_upstreams: s.caller_upstreams.to_vec(),
                token_exchange_upstreams: s.token_exchange_upstreams.to_vec(),
                route_auth: s.route_auth.cloned(),
                expected_units: s.expected_units.cloned(),
                private_reach: s.private_reach.into(),
                version,
            },
        );
    }

    fn secret_deps(
        &self,
        at: usize,
        instances: &[(KindCode, InstanceSpec<'_>)],
        sugars: &busbar_contract::secret_ref::Sugars,
    ) -> Result<Vec<usize>, OpenError> {
        let s = &instances[at].1;
        let Some(entry) = self.entry_of(s.identity) else {
            return Ok(Vec::new());
        };
        let paths = |wanted: u16| -> Vec<&str> {
            entry
                .described
                .items
                .iter()
                .filter(|(t, _)| *t == wanted)
                .filter_map(|(_, b)| core::str::from_utf8(b).ok())
                .collect()
        };
        let id = self.ids.next()?;
        let bound = self
            .binder
            .bind_any(
                id,
                s.config_json,
                &paths(tag::D_SECRET_PATH),
                &paths(tag::D_TRUST_PATH),
                &if instances[at].0 == KindCode::Export {
                    paths(busbar_plugin_sdk::export::tag::D_DEST_PATH)
                } else {
                    Vec::new()
                },
                &paths(tag::D_REF_PATH),
            )
            .map_err(|e| OpenError::Config {
                code: refused::R_CONFIG,
                text: format!("{}: {e:?}", s.name),
                error: None,
            })?;
        let _unbound = chains::Unbind::new(Arc::clone(&self.binder), id);
        let config = SecureJson::parse(&bound).unwrap_or_default();
        let mut handles = Vec::new();
        secret_handles(config.view(), &mut handles);
        let mut out = Vec::new();
        for handle in handles {
            let Some(module) = self
                .binder
                .secret(id, handle)
                .and_then(|r| r.source_module().map(str::to_owned))
            else {
                continue;
            };
            let index = self
                .secret_index(&module, instances, sugars)
                .ok_or_else(|| {
                    OpenError::Unknown(format!(
                        "{}: secret reference names no configured instance '{module}'",
                        s.name
                    ))
                })?;
            if !out.contains(&index) {
                out.push(index);
            }
        }
        Ok(out)
    }

    /// Plugin describe facts for admin/health (never shown to another plugin).
    pub fn described(&self, identity: &str) -> Option<Described> {
        self.images.described(identity)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CoreValue {
    ProducerScopes,
    PublicUrl,
    RouteAuth,
}

/// Core-injected bag positions written before `open` and stripped/restored from settled output.
/// Both `write_core_values` and `restore_core_values` iterate this single list.
pub(crate) const CORE_WRITTEN: [(KindCode, u16, &str, CoreValue); 3] = [
    (
        KindCode::Export,
        busbar_plugin_sdk::export::tag::D_SCOPES_PATH,
        "pull scopes",
        CoreValue::ProducerScopes,
    ),
    (
        KindCode::Plane,
        busbar_plugin_sdk::plane::tag::D_PUBLIC_URL_PATH,
        "public_url",
        CoreValue::PublicUrl,
    ),
    (
        KindCode::Plane,
        busbar_plugin_sdk::plane::tag::D_ROUTE_AUTH_PATH,
        "route auth facts",
        CoreValue::RouteAuth,
    ),
];

#[derive(Clone)]
pub struct Described {
    pub kind: KindCode,
    pub methods: u64,
    pub facts: u64,
    pub items: Vec<(u16, Vec<u8>)>,
    pub schema: Option<Box<str>>,
    pub metrics: Vec<MetricInfo>,
    pub endpoint_paths: Box<[busbar_ports::codec::endpoint_paths::EndpointPath]>,
}

impl Described {
    pub fn resolves_offline(&self) -> bool {
        self.kind == KindCode::Secret
            && self
                .items
                .iter()
                .any(|(t, _)| *t == busbar_plugin_sdk::secret::tag::D_RESOLVES_OFFLINE)
    }

    pub fn formats(&self) -> Option<busbar_plugin_sdk::records::FormatsRec> {
        let (t, body) = self.items.iter().find(|(t, _)| *t == tag::D_FORMATS)?;
        busbar_plugin_sdk::records::Rec { tag: *t, body }.pod().ok()
    }

    pub fn endpoint_paths(&self) -> &[busbar_ports::codec::endpoint_paths::EndpointPath] {
        &self.endpoint_paths
    }

    pub fn ledger_things(&self) -> std::sync::Arc<[Box<str>]> {
        self.items
            .iter()
            .filter(|(t, _)| *t == tag::D_LEDGER)
            .filter_map(|(_, body)| {
                busbar_plugin_sdk::host_side::answer::decode_ledger_decl(body)
                    .ok()
                    .map(Box::from)
            })
            .collect()
    }

    /// Exact describe texts, in image order. Admission validates D_UPSTREAM_PATH before exposing it.
    pub fn paths(&self, wanted: u16) -> impl Iterator<Item = &str> {
        self.items.iter().filter_map(move |(tag, body)| {
            (*tag == wanted)
                .then(|| core::str::from_utf8(body).ok())
                .flatten()
        })
    }

    /// Registration-walk `D_UPSTREAM_PATH` pointers (empty when `member_paths` handles provider-backed members).
    pub fn registration_paths(&self) -> impl Iterator<Item = &str> {
        let walks_registrations = !self.walks_provider_members();
        self.paths(busbar_plugin_sdk::plane::tag::D_UPSTREAM_PATH)
            .filter(move |_| walks_registrations)
    }

    /// Provider-backed catalog member paths for planes declaring both protocol words and provider schema.
    pub fn member_paths(&self) -> impl Iterator<Item = &str> {
        let walks_members = self.walks_provider_members();
        self.paths(busbar_plugin_sdk::plane::tag::D_UPSTREAM_PATH)
            .filter(move |_| walks_members)
    }

    fn walks_provider_members(&self) -> bool {
        use busbar_plugin_sdk::plane::tag::{D_PROVIDER_PROTOCOL, D_PROVIDER_SCHEMA};
        self.paths(D_PROVIDER_PROTOCOL).next().is_some()
            && self.paths(D_PROVIDER_SCHEMA).next().is_some()
    }

    /// Inject core-owned values (`CORE_WRITTEN` and `D_CALLER_UPSTREAMS_PATH`) into the bound bag.
    /// Rejects conflicting operator values already present at those paths.
    pub fn write_core_values(
        &self,
        v: &mut SecureJson,
        public_url: Option<&str>,
        caller_upstreams: &[Box<str>],
        token_exchange_upstreams: &[Box<str>],
        route_auth: Option<&json::Value>,
        name: &str,
    ) -> Result<(), OpenError> {
        for (p, _, value, core) in self.core_written(public_url, route_auth) {
            let Some(core) = core else {
                continue;
            };
            if value == CoreValue::PublicUrl
                && v.pointer(p)
                    .is_some_and(|held| !held.is_null() && !held.same_value(&core))
            {
                return Err(chains::public_url_differs(name, p));
            }
            chains::set_at(v, p, &core, name, None)?;
        }
        if self.kind != KindCode::Plane {
            return Ok(());
        }
        for p in self.paths(busbar_plugin_sdk::plane::tag::D_CALLER_UPSTREAMS_PATH) {
            let facts = self.upstream_binding_facts(caller_upstreams, token_exchange_upstreams);
            // Accept the older array only when it still matches the resolved callers.
            chains::set_at(v, p, &facts, name, Some("caller_upstreams"))?;
        }
        Ok(())
    }

    pub(crate) fn core_written(
        &self,
        public_url: Option<&str>,
        route_auth: Option<&json::Value>,
    ) -> Vec<(&str, &'static str, CoreValue, Option<json::Value>)> {
        CORE_WRITTEN
            .iter()
            .filter(|(kind, ..)| *kind == self.kind)
            .flat_map(|&(_, wanted, what, value)| self.paths(wanted).map(move |p| (p, what, value)))
            .map(|(p, what, value)| {
                let core = match value {
                    CoreValue::ProducerScopes => Some(producer_scopes()),
                    CoreValue::PublicUrl => public_url.map(json::Value::from),
                    CoreValue::RouteAuth => route_auth.cloned(),
                };
                (p, what, value, core)
            })
            .collect()
    }

    /// Strip core-written positions from a settled answer and restore the operator's original values,
    /// refusing if the plugin mutated a core-written position to a different value.
    pub(crate) fn restore_core_values(
        &self,
        settled: &mut SecureJson,
        operator: Option<&SecureJson>,
        public_url: Option<&str>,
        route_auth: Option<&json::Value>,
        name: &str,
    ) -> Result<bool, OpenError> {
        let mut restored = false;
        for (pointer, what, _, core) in self.core_written(public_url, route_auth) {
            let original = operator.and_then(|bag| bag.pointer(pointer));
            let Ok((mut parent, key)) = chains::core_value_slot(settled, pointer, name) else {
                continue;
            };
            let answer = parent.view().get(&key);
            let held = |answer: SecureJsonView<'_>| match (&core, original) {
                (Some(core), _) => answer.same_value(core),
                (None, Some(original)) => answer.same(original),
                (None, None) => false,
            };
            if !answer.is_none_or(|answer| answer.is_null() || held(answer)) {
                return Err(chains::plan_error(match core {
                    Some(_) => format!("{name}: open CONFIG changed core's {what} at {pointer}"),
                    None => format!("{name}: open CONFIG changed the value at {pointer}"),
                }));
            }
            if chains::unchanged(answer, original) {
                continue;
            }
            if let Some(original) = original {
                parent.insert(&key, original).map_err(|_| {
                    chains::plan_error(format!("{name}: open CONFIG cannot be re-encoded"))
                })?;
            } else {
                parent.remove(&key);
            }
            restored = true;
        }
        Ok(restored)
    }

    /// Both representations occupy the same protected position on every host.
    pub(crate) fn upstream_binding_facts(
        &self,
        callers: &[Box<str>],
        exchanges: &[Box<str>],
    ) -> json::Value {
        let names = |names: &[Box<str>]| {
            json::Value::from(
                names
                    .iter()
                    .map(|n| json::Value::from(&**n))
                    .collect::<Vec<_>>(),
            )
        };
        if self.facts & busbar_plugin_sdk::plane::FB_UPSTREAM_BINDING_FACTS == 0 {
            return names(callers);
        }
        let mut facts = json::Map::new();
        facts.insert("caller_upstreams".to_owned(), names(callers));
        facts.insert("token_exchange_upstreams".to_owned(), names(exchanges));
        json::Value::from(facts)
    }
}

fn producer_scopes() -> json::Value {
    let scopes = busbar_ports::export::PRODUCER_SCOPES
        .iter()
        .map(|s| {
            let mut scope = json::Map::new();
            scope.insert("scope".to_owned(), json::Value::from(s.scope));
            scope.insert("path".to_owned(), json::Value::from(s.path));
            json::Value::from(scope)
        })
        .collect::<Vec<json::Value>>();
    json::Value::from(scopes)
}

/// Instance indices in phased boot execution order.
pub struct BootPlan {
    pub steps: Vec<(u32 /* instance index */, BootPhase)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootPhase {
    StoreSecrets, /* 2a */
    Store,        /* 2b */
    Rest,         /* 2c */
}

/// Settled settings returned by an instance's `open` in operator form (secret references restored).
pub struct Settled {
    pub config_json: busbar_contract::secure::SecureVec,
    pub core_cfg: Vec<CoreCfg>,
    /// `false` when a converting open emitted no `CONFIG` record (`config_json` is unchanged).
    pub answered: bool,
}

/// section = abi::core_cfg::*; value_json in that section's grammar.
pub struct CoreCfg {
    pub section: u32,
    pub name: Box<str>,
    pub value_json: busbar_contract::secure::SecureVec,
}

#[derive(Clone)]
pub struct MetricInfo {
    pub id: u32,
    pub kind: u32,
    pub name: Box<str>,
    pub help: Box<str>,
    pub label_keys: Vec<Box<str>>,
}

/// Per-slot attribution and scrub metadata written under the cold mutex while free and read lock-free while leased.
pub struct SlotRecord {
    pub kind: KindCode,
    pub name: Arc<str>,
    pub scrub: Arc<Scrub>,
    pub errors: &'static ErrorBook,
    pub undeclared_warned: AtomicBool,
}

/// Per-image declared error code table (leaked once per declaring image since images stay resident).
pub enum ErrorBook {
    Declared {
        identity: &'static str,
        numbers: &'static [u16],
    },
    /// Malformed `D_ERRORS`: suppress both rendered codes and undeclared-number warnings.
    Refused,
    None,
}

impl ErrorBook {
    /// Resolve a plugin-reported error number; sets `latch` on the first undeclared number per slot.
    pub fn resolve(&self, n: u32, latch: &AtomicBool) -> Option<PluginCode> {
        match self {
            ErrorBook::Refused => None,
            _ if n == 0 => None,
            ErrorBook::Declared {
                identity, numbers, ..
            } if n <= 9999 && numbers.binary_search(&(n as u16)).is_ok() => Some(PluginCode {
                plugin: identity,
                number: n as u16,
            }),
            _ => {
                if !latch.load(Ordering::Relaxed) {
                    latch.store(true, Ordering::Relaxed);
                    busbar_contract::diag_warn!(
                        busbar_contract::diagnostic::PLUGIN_ERROR_NUMBER_UNDECLARED,
                        number = n,
                        "plugin error number not declared"
                    );
                }
                None
            }
        }
    }

    /// Lookup for host-raised error numbers without touching the undeclared-warning latch.
    pub fn declared(&self, n: u16) -> Option<PluginCode> {
        match self {
            ErrorBook::Declared { identity, numbers }
                if n != 0 && n <= 9999 && numbers.binary_search(&n).is_ok() =>
            {
                Some(PluginCode {
                    plugin: identity,
                    number: n,
                })
            }
            _ => None,
        }
    }
}

fn decode_errors<'a>(
    bodies: &[&[u8]],
    identity: impl FnOnce() -> Result<&'a str, crate::scan::IdentityFault>,
) -> Option<ErrorBook> {
    let body = match bodies {
        [] => return Some(ErrorBook::None),
        [one] => *one,
        _ => return None,
    };
    if body.is_empty() || !body.len().is_multiple_of(2) || body.len() > 512 {
        return None;
    }
    let mut numbers: Vec<u16> = Vec::with_capacity(body.len() / 2);
    for pair in body.as_chunks::<2>().0 {
        let n = u16::from_le_bytes(*pair);
        if n == 0 || n > 9999 || numbers.last().is_some_and(|prev| n <= *prev) {
            return None;
        }
        numbers.push(n);
    }
    let name = identity().ok()?;
    Some(ErrorBook::Declared {
        identity: Box::leak(name.to_owned().into_boxed_str()),
        numbers: Box::leak(numbers.into_boxed_slice()),
    })
}

fn name_conflict<'a, W: Iterator<Item = &'a str>>(
    admitted: impl Iterator<Item = (&'a str, W)>,
    identity: &str,
    former_names: &[&str],
) -> Option<Refusal> {
    let conflict = |field: &'static str, word: &str| Refusal {
        code: RefusalCode::NameConflict,
        field,
        plugin: Some(Box::from(identity)),
        have: word.to_owned(),
        want: "a word no other admitted plugin answers to".to_owned(),
        link: None,
    };
    if former_names.contains(&identity) {
        return Some(conflict("former_names", identity));
    }
    for (other, words) in admitted {
        let words: Vec<&str> = words.collect();
        if other == identity {
            return Some(conflict("identity", identity));
        }
        if let Some(word) = former_names
            .iter()
            .find(|w| **w == other || words.contains(w))
        {
            return Some(conflict("former_names", word));
        }
        if words.contains(&identity) {
            return Some(conflict("identity", identity));
        }
    }
    None
}

/// Validated `ENDPOINT` record declared by a plugin's `CHECK` answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeclaredEndpoint {
    pub op: u32,
    pub flags: u32,
    pub dest: Box<str>,
}

pub(crate) fn refuse_unstated_settles(answer: &[u8], name: &str) -> Result<(), OpenError> {
    let refuse = |text: String| OpenError::Config {
        code: refused::R_CONFIG,
        text,
        error: None,
    };
    use busbar_plugin_sdk::host_side::codec::check::{holds_any, SETTLED_TAGS};
    match holds_any(answer, &SETTLED_TAGS) {
        Err(_) => Err(refuse(format!("{name}: the check answer holds a malformed record"))),
        Ok(true) => Err(refuse(format!(
            "{name}: the check answer holds settled records, but the image does not state FMT_CHECK_SETTLES"
        ))),
        Ok(false) => Ok(()),
    }
}

pub(crate) fn refuse_unstated_narration(answer: &[u8], name: &str) -> Result<(), OpenError> {
    match busbar_plugin_sdk::host_side::codec::check::holds_any(answer, &[tag::BOOT_LINE]) {
        Err(_) => Err(boot_line_refusal(format!(
            "{name}: the answer holds a malformed record"
        ))),
        Ok(true) => Err(boot_line_refusal(format!(
            "{name}: the answer holds boot lines, but the image does not state FMT_NARRATES"
        ))),
        Ok(false) => Ok(()),
    }
}

fn boot_line_refusal(text: String) -> OpenError {
    OpenError::Config {
        code: refused::R_CONFIG,
        text,
        error: None,
    }
}

/// Output destination for a plane's boot narration line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootLineKind {
    Stderr,
    Info,
}

/// Decoded `BOOT_LINE` record from a plane's `narrate` answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootLine {
    pub kind: BootLineKind,
    pub text: Box<str>,
}

pub(crate) fn decode_boot_lines(answer: &[u8], name: &str) -> Result<Vec<BootLine>, OpenError> {
    let invalid = |why: &str| boot_line_refusal(format!("{name}: narrate {why}"));
    let mut lines = Vec::new();
    busbar_plugin_sdk::host_side::codec::check::read_boot_lines(answer, &mut |line| {
        lines.push(BootLine {
            kind: if line.stderr {
                BootLineKind::Stderr
            } else {
                BootLineKind::Info
            },
            text: Box::from(line.text),
        });
    })
    .map_err(invalid)?;
    Ok(lines)
}

/// Split `url` around any `userinfo@` segment so callers can omit credentials without allocating.
pub(crate) fn without_userinfo(url: &str) -> (&str, &str) {
    let authority_at = url.find("://").map_or(0, |at| at + 3);
    let authority_len = url[authority_at..]
        .find(['/', '?', '#'])
        .unwrap_or(url.len() - authority_at);
    match url[authority_at..authority_at + authority_len].rfind('@') {
        Some(at) => (&url[..authority_at], &url[authority_at + at + 1..]),
        None => (url, ""),
    }
}

fn decode_endpoints(answer: &[u8], name: &str) -> Result<Vec<DeclaredEndpoint>, OpenError> {
    let invalid = |why: &str| OpenError::Config {
        code: refused::R_CONFIG,
        text: format!("{name}: the plugin declared an invalid ENDPOINT ({why})"),
        error: None,
    };
    let mut out = Vec::new();
    busbar_plugin_sdk::host_side::codec::check::read_endpoints(answer, &mut |endpoint| {
        // Reject URLs containing credentials before any diagnostic can echo the destination.
        if busbar_contract::net::dest_holds_userinfo(endpoint.dest) {
            return Err(busbar_contract::net::DEST_USERINFO_REFUSED);
        }
        out.push(DeclaredEndpoint {
            op: endpoint.op,
            flags: endpoint.flags,
            dest: endpoint.dest.into(),
        });
        Ok(())
    })
    .map_err(invalid)?;
    Ok(out)
}

fn dest_host(dest: &str) -> &str {
    let rest = ["https://", "http://"]
        .iter()
        .find_map(|scheme| {
            dest.get(..scheme.len())
                .filter(|head| head.eq_ignore_ascii_case(scheme))
                .map(|_| &dest[scheme.len()..])
        })
        .unwrap_or(dest);
    if rest
        .get(..5)
        .is_some_and(|head| head.eq_ignore_ascii_case("unix:"))
    {
        return rest;
    }
    let authority = rest.split('/').next().unwrap_or(rest);
    match authority.strip_prefix('[') {
        Some(inner) => inner
            .find(']')
            .map_or(authority, |end| &authority[..end + 2]),
        None => authority
            .rsplit_once(':')
            .map_or(authority, |(host, _)| host),
    }
}

fn plaintext_refusal(name: &str, module: &str, dest: &str) -> String {
    let class = if dest
        .get(..5)
        .is_some_and(|head| head.eq_ignore_ascii_case("unix:"))
    {
        "unix socket"
    } else if dest
        .get(..7)
        .is_some_and(|head| head.eq_ignore_ascii_case("http://"))
    {
        "http"
    } else {
        "tcp"
    };
    let host = dest_host(dest);
    format!(
        "BUSBAR-3160: {name} (module {module}) would connect to {dest} without TLS ({class}, plaintext).\n\
         busbar 1.6.0 connects only over verified TLS, and nothing is exempt: not loopback, not unix sockets.\n\
         Fix it one of two ways:\n\
         \x20 1. Turn on TLS for this connection (the plugin's docs name its TLS setting) and make the server's\n\
         \x20    certificate verifiable: put its CA under outbound.tls.trust_anchors, or pin its key under\n\
         \x20    outbound.tls.destinations (match: {host}, verify: pin).\n\
         \x20 2. If verified TLS is not possible here, accept the risk explicitly. Add this line to the {name}\n\
         \x20    block of your configuration, and replace the reason:\n\
         \x20      insecure_transport: {{ accept: plaintext, reason: \"<why this is acceptable>\" }}\n\
         See https://getbusbar.com/docs/1.6/errors/BUSBAR-3160 and docs/migration-1.6.md#transport-security"
    )
}

fn judge_endpoints(
    name: &str,
    module: &str,
    accept: Accept,
    declared: &[DeclaredEndpoint],
) -> Result<(), OpenError> {
    let config = |text: String| OpenError::Config {
        code: refused::R_CONFIG,
        text,
        error: None,
    };
    let (mut plain, mut waived) = (false, false);
    for ep in declared {
        // Refuse cloud metadata hosts unconditionally at open, matching dial-time checks.
        if let Some(host) = busbar_contract::net::target_host(&ep.dest) {
            if busbar_contract::net::host_is_cloud_metadata(&host)
                || busbar_contract::net::host_is_link_local_v6(&host)
            {
                return Err(config(format!(
                    "BUSBAR-3132: {name} (module {module}) declares the endpoint `{}`, which targets a blocked \
                     cloud-metadata host '{host}' (cloud-metadata/IMDS endpoints are denied and no configuration \
                     admits them)",
                    ep.dest
                )));
            }
        }
        match transport_verdict(accept, ep.flags & need_flag::TLS_MASK, &ep.dest) {
            Verdict::Refuse => return Err(config(plaintext_refusal(name, module, &ep.dest))),
            Verdict::Plain => plain = true,
            Verdict::WaiveVerify => waived = true,
            Verdict::Verify => {}
        }
    }
    if declared.is_empty() {
        return Ok(());
    }
    let unused = (accept.0 & Accept::PLAINTEXT != 0 && !plain)
        || (accept.0 & Accept::UNVERIFIED_TLS != 0 && !waived);
    if unused {
        return Err(config(format!(
            "BUSBAR-3163: {name} (module {module}) sets insecure_transport, but none of its declared endpoints needs it"
        )));
    }
    Ok(())
}

/// Verify every `private_reach` entry matches a declared CHECK endpoint origin (`BUSBAR-3166`).
pub(crate) fn judge_private_reach(
    name: &str,
    module: &str,
    reach: &[busbar_ports::binder::ReachOrigin],
    declared: &[DeclaredEndpoint],
) -> Result<(), OpenError> {
    use busbar_ports::binder::{NetworkEndpoint, ReachOrigin};
    let origins: Vec<ReachOrigin> = declared
        .iter()
        .filter_map(|ep| NetworkEndpoint::new(ep.op, ep.flags, &ep.dest))
        .filter_map(|ep| ReachOrigin::of_endpoint(&ep))
        .collect();
    match reach
        .iter()
        .find(|entry| !origins.iter().any(|declared| entry.covers(declared)))
    {
        None => Ok(()),
        Some(entry) => Err(OpenError::Config {
            code: refused::R_CONFIG,
            text: format!(
                "BUSBAR-3166: {name} (module {module}) sets private_reach entry `{entry}`, which is not an origin \
                 the instance declares at check; private_reach lifts only a declared FETCH or OPEN origin, so \
                 remove the entry or configure the instance so it declares that origin",
                name = name.escape_debug(),
                module = module.escape_debug(),
            ),
            error: None,
        }),
    }
}

pub use busbar_plugin_sdk::host_side::driver::SlotCell;

mod breaker;
#[cfg(test)]
use breaker::integrity;
pub(crate) use breaker::unix_now;
pub use breaker::{
    BreakerCfgs, BreakerView, ProbeFuture, Probed, Reopen, StoreProber, UnknownKind,
};

const PAGE: usize = 64;
const FAN: usize = 512;
/// Slot indices stay below the watch word's 24-bit field.
const SLOTS_MAX: u32 = 1 << 24;

struct SlotEntry {
    cell: ArcSwapOption<SlotCell>,
    record: ArcSwapOption<SlotRecord>,
    breaker: ArcSwapOption<breaker::PluginBreaker>,
    epoch: AtomicU32,
    /// `true` while leased for image-level describe/check/open before `SlotLease::adopt`. Cold mutex only.
    image: AtomicBool,
}

impl SlotEntry {
    fn new() -> Self {
        SlotEntry {
            cell: ArcSwapOption::empty(),
            record: ArcSwapOption::empty(),
            breaker: ArcSwapOption::empty(),
            epoch: AtomicU32::new(0),
            image: AtomicBool::new(false),
        }
    }
}

type Page = Box<[SlotEntry; PAGE]>;
type Mid = Box<[OnceLock<Page>; FAN]>;

/// Paged table of watchdog/breaker slots (indices `< 2^24`, pages of 64 never moved or freed).
pub struct SlotTable {
    dir: Box<[OnceLock<Mid>; FAN]>,
    cold: Mutex<(Vec<u32>, u32)>,
    hung: std::sync::atomic::AtomicU64,
    /// Locked only while `cold` is held.
    tended: Mutex<Vec<breaker::Tended>>,
    breaker_cfgs: Mutex<Option<breaker::BreakerCfgs>>,
    /// Locked only while `cold` is held.
    store_probers: Mutex<Vec<(u32, u32, breaker::StoreProber)>>,
    /// Per-kind cooldown watermark in Unix seconds (`0` = closed); updated under `cold`, read lock-free.
    open_until: [std::sync::atomic::AtomicU64; KindCode::ALL.len()],
    /// Per-kind count of integrity-stopped instances; updated under `cold`, read lock-free.
    stopped: [std::sync::atomic::AtomicU32; KindCode::ALL.len()],
    /// Written only while `cold` is held.
    scrubs: ScrubInventory,
}

impl Default for SlotTable {
    fn default() -> Self {
        Self::new()
    }
}

impl SlotTable {
    pub fn scrub_of(&self, slot: u32) -> Option<Arc<Scrub>> {
        self.record(slot).map(|record| Arc::clone(&record.scrub))
    }

    pub(crate) fn scrubs(&self) -> &ScrubInventory {
        &self.scrubs
    }

    pub fn new() -> Self {
        SlotTable {
            dir: Box::new(core::array::from_fn(|_| OnceLock::new())),
            cold: Mutex::new((Vec::new(), 0)),
            hung: std::sync::atomic::AtomicU64::new(0),
            tended: Mutex::new(Vec::new()),
            breaker_cfgs: Mutex::new(None),
            store_probers: Mutex::new(Vec::new()),
            open_until: core::array::from_fn(|_| std::sync::atomic::AtomicU64::new(0)),
            stopped: core::array::from_fn(|_| std::sync::atomic::AtomicU32::new(0)),
            scrubs: ScrubInventory::default(),
        }
    }

    pub fn hung_total(&self) -> u64 {
        self.hung.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn entry(&self, slot: u32) -> Option<&SlotEntry> {
        let slot = slot as usize;
        let mid = self.dir.get(slot / (FAN * PAGE))?.get()?;
        let page = mid.get((slot / PAGE) % FAN)?.get()?;
        page.get(slot % PAGE)
    }

    pub(crate) fn record(&self, slot: u32) -> Option<Arc<SlotRecord>> {
        self.entry(slot)?.record.load_full()
    }

    /// Allocate a slot with a fresh epoch and `LIVE` cell under the cold mutex.
    pub fn alloc(self: &Arc<Self>, rec: SlotRecord, ceilings: &[u32; 64]) -> SlotLease {
        self.alloc_with(rec, ceilings, None)
    }

    pub fn alloc_with(
        self: &Arc<Self>,
        rec: SlotRecord,
        ceilings: &[u32; 64],
        own: Option<&BreakerCfgs>,
    ) -> SlotLease {
        let mut cold = self.cold.lock().unwrap_or_else(PoisonError::into_inner);
        let slot = match cold.0.pop() {
            Some(slot) => slot,
            None => {
                let next = cold.1;
                assert!(next < SLOTS_MAX, "plugin slot table exhausted");
                cold.1 += 1;
                next
            }
        };
        let at = slot as usize;
        let mid = self.dir[at / (FAN * PAGE)]
            .get_or_init(|| Box::new(core::array::from_fn(|_| OnceLock::new())));
        let page = mid[(at / PAGE) % FAN]
            .get_or_init(|| Box::new(core::array::from_fn(|_| SlotEntry::new())));
        let entry = &page[at % PAGE];
        let epoch = entry.epoch.load(Ordering::Relaxed).wrapping_add(1).max(1);
        entry.epoch.store(epoch, Ordering::Relaxed);
        entry.image.store(false, Ordering::Relaxed);
        let cell = Arc::new(SlotCell::new(epoch, ceilings));
        let breaker = Arc::new(self.new_breaker(rec.kind, &rec.name, own));
        let rec = Arc::new(rec);
        self.scrubs.insert(slot, Arc::clone(&rec.scrub));
        entry.record.store(Some(Arc::clone(&rec)));
        entry.breaker.store(Some(breaker));
        entry.cell.store(Some(Arc::clone(&cell)));
        drop(cold);
        SlotLease {
            slot,
            epoch,
            table: Arc::clone(self),
            cell,
            record: rec,
            armed: true,
        }
    }

    /// Lock-free `(ceiling_us, epoch)` view for `watch::scan`.
    pub fn watch_view(&self, slot: u32, entry: u8) -> (u32, u32) {
        match self.entry(slot).and_then(|e| e.cell.load_full()) {
            Some(cell) => {
                let us = cell
                    .ceilings_us()
                    .get(usize::from(entry))
                    .map_or(u32::MAX, |c| c.load(Ordering::Relaxed));
                (us, cell.epoch())
            }
            None => (u32::MAX, 0),
        }
    }

    /// Watchdog hard-limit callback: opens the slot's breaker and records the stuck call for tending.
    pub fn hung(
        &self,
        slot: u32,
        epoch: u32,
        entry: u8,
        busy_ms: u64,
        holder: &crate::watchdog::Holder<'_>,
    ) {
        let _cold = self.cold.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(e) = self.entry(slot) else { return };
        let (Some(cell), Some(rec), Some(breaker)) = (
            e.cell.load_full(),
            e.record.load_full(),
            e.breaker.load_full(),
        ) else {
            return;
        };
        if !matches!(
            cell.state(epoch),
            Some(SlotCell::LIVE | SlotCell::FAULTED | SlotCell::OPEN | SlotCell::PROBE)
        ) {
            return;
        }
        self.hung.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        tracing::error!(
            kind = ?rec.kind,
            instance = &*rec.name,
            entry,
            method = crate::watchdog::entry_name(rec.kind, entry),
            busy_ms,
            thread = holder.name.unwrap_or("unnamed"),
            thread_id = holder.id,
            watch_word = holder.word,
            "plugin_hung: a plugin entry passed its watchdog hard limit on the named thread; the instance is open"
        );
        let word = (!e.image.load(Ordering::Relaxed)).then_some(holder.word);
        self.hang_locked(slot, epoch, word, &cell, &rec, &breaker);
    }

    pub(crate) fn fault(
        &self,
        slot: u32,
        image_owned: bool,
        reason: busbar_plugin_sdk::fail::FaultReason,
    ) {
        self.fault_judged(slot, image_owned, reason, false);
    }

    fn fault_judged(
        &self,
        slot: u32,
        image_owned: bool,
        reason: busbar_plugin_sdk::fail::FaultReason,
        refused: bool,
    ) {
        let _cold = self.cold.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(e) = self.entry(slot) else { return };
        let (Some(cell), Some(rec)) = (e.cell.load_full(), e.record.load_full()) else {
            return;
        };
        tracing::error!(
            kind = ?rec.kind,
            instance = &*rec.name,
            image_owned,
            reason = ?reason,
            "plugin_fault: a plugin entry broke the interface contract"
        );
        let Some(breaker) = e.breaker.load_full().filter(|_| !image_owned) else {
            return;
        };
        let epoch = cell.epoch();
        self.before_fault_locked(epoch, &cell, &rec, &breaker, refused, unix_now());
        self.fault_locked(slot, epoch, reason, &cell, &rec, &breaker);
    }

    fn release(&self, slot: u32, epoch: u32) {
        let mut cold = self.cold.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(e) = self.entry(slot) else { return };
        if e.epoch.load(Ordering::Relaxed) != epoch {
            return;
        }
        let kind = e.record.load_full().map(|rec| rec.kind);
        e.cell.store(None);
        self.scrubs.remove(slot);
        e.record.store(None);
        e.breaker.store(None);
        // Wipe any open host digest streams before this slot index can be reused.
        busbar_plugin_sdk::host_side::digest_streams::close_slot(slot);
        cold.0.push(slot);
        if let Some(kind) = kind {
            self.note_open_until_locked(kind);
        }
    }
}

/// RAII lease on a [`SlotTable`] slot; returns the slot on drop after all entries have exited.
pub struct SlotLease {
    slot: u32,
    epoch: u32,
    table: Arc<SlotTable>,
    cell: Arc<SlotCell>,
    record: Arc<SlotRecord>,
    armed: bool,
}

impl Drop for SlotLease {
    fn drop(&mut self) {
        if self.armed {
            self.table.release(self.slot, self.epoch);
        }
    }
}

impl SlotLease {
    pub(crate) fn table(&self) -> &Arc<SlotTable> {
        &self.table
    }
    pub fn slot(&self) -> u32 {
        self.slot
    }

    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    pub fn record(&self) -> &SlotRecord {
        &self.record
    }

    pub fn cell(&self) -> &Arc<SlotCell> {
        &self.cell
    }

    pub fn is_live(&self) -> bool {
        self.armed && self.cell.serving(self.epoch)
    }

    pub(crate) fn own_by_image(&self) {
        let _cold = self
            .table
            .cold
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(e) = self.table.entry(self.slot) {
            if e.epoch.load(Ordering::Relaxed) == self.epoch {
                e.image.store(true, Ordering::Relaxed);
            }
        }
    }

    /// Transfer ownership from image-open to the live instance under the cold mutex.
    /// Returns `false` if an image-owned hang already opened the slot.
    pub(crate) fn adopt(&self) -> bool {
        let _cold = self
            .table
            .cold
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(e) = self.table.entry(self.slot) {
            if e.epoch.load(Ordering::Relaxed) == self.epoch {
                e.image.store(false, Ordering::Relaxed);
            }
        }
        self.is_live()
    }

    /// Transfer ownership of this lease without releasing the slot.
    pub fn take(&mut self) -> SlotLease {
        let lease = SlotLease {
            slot: self.slot,
            epoch: self.epoch,
            table: Arc::clone(&self.table),
            cell: Arc::clone(&self.cell),
            record: Arc::clone(&self.record),
            armed: self.armed,
        };
        self.armed = false;
        lease
    }
}

pub enum Reconfigured {
    Opened(OpenedPort),
    Stale,
}

pub enum OpenedPort {
    Store(StoreHandle),
    Secret(Arc<dyn SecretPort>),
    Auth(Arc<dyn AuthPort>),
    Hook(Arc<dyn HookPort>),
    Export(Arc<dyn ExportPort>),
    Plane(Arc<dyn PlanePort>),
    Transport(Arc<dyn TransportPort>),
}

type HookOpened = Result<(Arc<dyn HookPort>, InstanceLimits), OpenError>;

/// Error returned while opening or checking a plugin instance.
/// `Display` emits only core text and resolved codes; scrubbed plugin text is kept separate.
#[derive(Debug)]
pub enum OpenError {
    Refused {
        refusal: Box<Refusal>,
        error: Option<PluginCode>,
    },
    Config {
        code: u32,
        text: String,
        error: Option<PluginCode>,
    },
    Failed {
        code: u32,
        text: String,
        error: Option<PluginCode>,
    },
    Call(CallError),
    Unknown(String),
}

#[cfg(test)]
mod l2_tests {
    use super::*;

    fn walk(deps: &[Vec<usize>], from: usize) -> Result<Vec<u32>, OpenError> {
        let mut kinds = vec![KindCode::Store];
        kinds.extend(deps.iter().map(|_| KindCode::Secret));
        let mut of = |at: usize| {
            Ok(if at == 0 {
                vec![from + 1]
            } else {
                deps[at - 1].iter().map(|d| d + 1).collect()
            })
        };
        let plan = chains::plan_order(&kinds, &[], &mut of)?;
        Ok(plan
            .into_iter()
            .filter(|(_, phase)| matches!(phase, BootPhase::StoreSecrets))
            .map(|(i, _)| i - 1)
            .collect())
    }

    #[test]
    fn secret_dependencies_come_first_and_once() {
        let deps = vec![vec![1, 2], vec![2], vec![]];
        assert_eq!(walk(&deps, 0).unwrap(), vec![2, 1, 0]);
    }

    #[test]
    fn a_secret_cycle_refuses_config_naming_the_indices() {
        let deps = vec![vec![1], vec![0]];
        let err = walk(&deps, 0).unwrap_err();
        assert!(
            matches!(&err, OpenError::Config { text, .. } if text.contains("reference each other"))
        );
    }

    #[test]
    fn a_secret_chain_deeper_than_four_is_refused() {
        let deps = vec![vec![1], vec![2], vec![3], vec![4], vec![5], vec![]];
        assert!(matches!(walk(&deps, 0), Err(OpenError::Config { .. })));
        let four = vec![vec![1], vec![2], vec![3], vec![]];
        assert_eq!(walk(&four, 0).unwrap(), vec![3, 2, 1, 0]);
    }

    fn body(numbers: &[u16]) -> Vec<u8> {
        numbers.iter().flat_map(|n| n.to_le_bytes()).collect()
    }

    #[test]
    fn a_bad_d_errors_list_is_refused() {
        let ok = || Ok("acme");
        let b = body(&[7071, 7071]);
        assert!(decode_errors(&[&b], ok).is_none());
        let b = body(&[10000]);
        assert!(decode_errors(&[&b], ok).is_none());
        let b = body(&[1]);
        assert!(decode_errors(&[&b, &b], ok).is_none());
        assert!(decode_errors(&[&b[..1]], ok).is_none());
        assert!(matches!(decode_errors(&[], ok), Some(ErrorBook::None)));
    }

    #[test]
    fn a_declared_number_resolves_and_an_undeclared_one_does_not() {
        let b = body(&[3, 7]);
        let book = decode_errors(&[&b], || Ok("acme-store")).unwrap();
        let latch = AtomicBool::new(false);
        assert_eq!(
            book.resolve(7, &latch).unwrap().to_string(),
            "BUSBAR-acme-store-0007"
        );
        assert!(book.resolve(4, &latch).is_none());
        assert!(latch.load(Ordering::Relaxed));
        assert!(book.resolve(0, &latch).is_none());
    }

    #[test]
    fn a_former_name_may_not_shadow_an_admitted_plugin() {
        let admitted = [("a", vec!["old-a"])];
        let it = || admitted.iter().map(|(i, w)| (*i, w.iter().copied()));
        assert!(name_conflict(it(), "b", &["old-a"]).is_some());
        assert!(name_conflict(it(), "old-a", &[]).is_some());
        assert!(name_conflict(it(), "a", &[]).is_some());
        assert!(name_conflict(it(), "b", &["old-b"]).is_none());
    }

    #[test]
    fn slots_are_leased_quarantined_and_reused() {
        let table = Arc::new(SlotTable::new());
        let rec = || SlotRecord {
            kind: KindCode::Store,
            name: Arc::from("s"),
            scrub: Arc::new(Scrub::new()),
            errors: &ErrorBook::None,
            undeclared_warned: AtomicBool::new(false),
        };
        let row = [7u32; 64];
        let mut lease = table.alloc(rec(), &row);
        assert!(lease.is_live());
        let (slot, (us, epoch)) = (lease.slot(), table.watch_view(lease.slot(), 3));
        assert_eq!(us, 7);
        table.hung(slot, epoch, 3, 9, &crate::watchdog::Holder::UNKNOWN);
        assert!(!lease.is_live());
        let inert = lease.take();
        drop(lease);
        assert_eq!(table.alloc(rec(), &row).slot(), slot + 1);
        drop(inert);
        assert_eq!(table.alloc(rec(), &row).slot(), slot);
    }

    #[test]
    fn slots_max_admits_n_and_refuses_n_plus_one() {
        assert_eq!(SLOTS_MAX, 16_777_216);
        let table = Arc::new(SlotTable::new());
        let rec = || SlotRecord {
            kind: KindCode::Store,
            name: Arc::from("s"),
            scrub: Arc::new(Scrub::new()),
            errors: &ErrorBook::None,
            undeclared_warned: AtomicBool::new(false),
        };
        let row = [7u32; 64];
        table.cold.lock().unwrap_or_else(PoisonError::into_inner).1 = SLOTS_MAX - 1;
        let last = table.alloc(rec(), &row);
        assert_eq!(last.slot(), 16_777_215);
        let refused = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            table.alloc(rec(), &row).slot()
        }));
        let payload = refused.expect_err("the 16,777,217th slot is refused");
        let text = payload
            .downcast_ref::<&str>()
            .map(|text| (*text).to_owned())
            .or_else(|| payload.downcast_ref::<String>().cloned())
            .unwrap_or_default();
        assert!(text.contains("plugin slot table exhausted"), "{text}");
        drop(last);
    }
}

pub(crate) struct KindItems {
    sugars: Vec<SugarDecl>,
    issued: Vec<(Box<str>, IssuedShape)>,
}

fn decode_kind_items(
    described: &Described,
    describe: busbar_plugin_sdk::records::Records<'_>,
    identity: &str,
) -> Result<KindItems, Refusal> {
    let bad = |field: &'static str, e: busbar_plugin_sdk::records::RecErr| {
        Refusal::new(
            RefusalCode::DescribeInvalid,
            field,
            format!("{e:?}"),
            "the item grammar of the kind's describe",
        )
    };
    let mut out = KindItems {
        sugars: Vec::new(),
        issued: Vec::new(),
    };
    match described.kind {
        KindCode::Secret => {
            busbar_ports::codec::secret::decode_resolves_offline(describe)
                .map_err(|e| bad("describe.resolves_offline", e))?;
            let who: Arc<str> = Arc::from(identity);
            out.sugars = busbar_ports::codec::secret::decode_sugars(describe)
                .map_err(|e| bad("describe.sugar", e))?
                .into_iter()
                .map(|mut sugar| {
                    sugar.identity = Arc::clone(&who);
                    sugar
                })
                .collect();
        }
        KindCode::Auth => {
            out.issued = busbar_ports::codec::auth::decode_issued_shape(describe)
                .map_err(|e| bad("describe.issued_shape", e))?
                .into_iter()
                .collect();
        }
        KindCode::Plane => {
            crate::adapters::plane::decode_describe(describe, described.methods, described.facts)
                .map_err(|e| {
                if crate::adapters::plane::retired_describe(e) {
                    let diag = busbar_contract::diagnostic::PLANE_RETIRED_WORD;
                    busbar_contract::diag_warn!(
                        diag,
                        plugin = identity,
                        word = e.0,
                        "a plane image's describe states a word the plugin interface retired: the image is refused"
                    );
                }
                Refusal::new(
                    RefusalCode::DescribeInvalid,
                    e.0,
                    "a describe the plane rules refuse",
                    "the plane describe grammar",
                )
            })?;
        }
        KindCode::Hook => {
            busbar_ports::codec::hook::decode_words(describe)
                .map_err(|e| bad("describe.word", e))?;
        }
        KindCode::Export => {
            busbar_ports::codec::export::decode_delivery(describe, described.methods)
                .map_err(|e| bad("describe.delivery", e))?;
        }
        KindCode::Store | KindCode::Transport => {}
    }
    Ok(out)
}

static ACTIVE: OnceLock<Arc<SlotTable>> = OnceLock::new();

/// Breaker health state emitted in `plugin.health` audit rows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HealthState {
    Open,
    Probing,
    Closed,
    Stopped,
    Reopened,
}

impl HealthState {
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            HealthState::Open => "open",
            HealthState::Probing => "probing",
            HealthState::Closed => "closed",
            HealthState::Stopped => "stopped",
            HealthState::Reopened => "reopened",
        }
    }
}

/// Core-authored cause emitted in `plugin.health` audit rows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HealthCause {
    Fault,
    Hung,
    Integrity,
    Cooldown,
    Probe,
    Returned,
    Operator,
}

impl HealthCause {
    const ALL: [HealthCause; 7] = [
        HealthCause::Fault,
        HealthCause::Hung,
        HealthCause::Integrity,
        HealthCause::Cooldown,
        HealthCause::Probe,
        HealthCause::Returned,
        HealthCause::Operator,
    ];

    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            HealthCause::Fault => "fault",
            HealthCause::Hung => "hung",
            HealthCause::Integrity => "integrity",
            HealthCause::Cooldown => "cooldown",
            HealthCause::Probe => "probe",
            HealthCause::Returned => "returned",
            HealthCause::Operator => "operator",
        }
    }

    pub(crate) fn code(self) -> u8 {
        Self::ALL
            .iter()
            .position(|cause| *cause == self)
            .map_or(0, |at| at as u8 + 1)
    }

    pub(crate) fn of_code(code: u8) -> Option<HealthCause> {
        Self::ALL.get(usize::from(code).checked_sub(1)?).copied()
    }
}

/// Audit sink for plugin breaker state changes: `(kind, instance, state, cause)`.
pub type HealthSink = fn(&'static str, &str, HealthState, HealthCause);

static HEALTH_SINK: OnceLock<HealthSink> = OnceLock::new();

/// Install the process-wide plugin health sink (set once; later calls are ignored).
pub fn set_health_sink(sink: HealthSink) {
    let _ = HEALTH_SINK.set(sink);
}

/// Audit sink for plugin load refusals: `(kind, instance, fail_code, scrubbed_reason)`.
pub type DeclineSink = fn(&'static str, &str, u32, &str);

static DECLINE_SINK: OnceLock<DeclineSink> = OnceLock::new();

/// Install the process-wide decline sink (set once; later calls are ignored).
pub fn set_decline_sink(sink: DeclineSink) {
    let _ = DECLINE_SINK.set(sink);
}

#[must_use]
pub fn declined_message(reason: &str) -> String {
    format!("plugin declined to load: {reason}")
}

pub(crate) fn declined(kind: KindCode, instance: &str, error: OpenError) -> OpenError {
    if let (
        Some(sink),
        OpenError::Config { code, text, .. } | OpenError::Failed { code, text, .. },
    ) = (DECLINE_SINK.get(), &error)
    {
        sink(kind.word(), instance, *code, text);
    }
    error
}

pub(crate) fn settle_probe(slot: u32, epoch: u32, won: u64, probed: Probed) {
    if let Some(table) = ACTIVE.get() {
        table.settle_probe_won(slot, epoch, won, probed);
    }
}

pub(crate) fn probe_won(slot: u32) -> u64 {
    ACTIVE.get().map_or(0, |table| table.probe_won(slot))
}

pub(crate) fn answered(slot: u32, epoch: u32, streak: bool) {
    if let Some(table) = ACTIVE.get() {
        table.answered(slot, epoch, streak);
    }
}

/// Returns `true` if any leased instance of `kind` is latched `STOPPED`.
pub fn kind_stopped(kind: KindCode) -> bool {
    ACTIVE.get().is_some_and(|table| table.kind_stopped(kind))
}

/// Spawn background `clock` recovery probes for open stores whose cooldown has elapsed.
pub fn probe_open_stores() {
    let (Some(table), Ok(runtime)) = (ACTIVE.get(), tokio::runtime::Handle::try_current()) else {
        return;
    };
    for (slot, epoch, won, prober) in table.store_probes_won(unix_now()) {
        let table = Arc::clone(table);
        drop(runtime.spawn(async move {
            let probed = prober().await;
            table.settle_probe_won(slot, epoch, won, probed);
        }));
    }
}

fn report_health(kind: KindCode, instance: &str, state: HealthState, cause: HealthCause) {
    if let Some(sink) = HEALTH_SINK.get() {
        sink(kind.word(), instance, state, cause);
    }
}

/// Install process-wide watch, fault, and scrubbed log sinks once.
pub(crate) fn install_sinks(slots: &Arc<SlotTable>) -> Result<(), String> {
    if let Err(candidate) = ACTIVE.set(Arc::clone(slots)) {
        return if ACTIVE
            .get()
            .is_some_and(|active| Arc::ptr_eq(active, &candidate))
        {
            Ok(())
        } else {
            Err("process plugin sinks already belong to another slot table".into())
        };
    }
    crate::host_fns::install();
    busbar_plugin_sdk::host_side::watch::init();
    busbar_plugin_sdk::host_side::driver::set_fault_sink(|slot, image_owned, reason| {
        if let Some(table) = ACTIVE.get() {
            table.fault(slot, image_owned, reason);
        }
    });
    busbar_plugin_sdk::host_side::driver::set_refusal_sink(|slot, reason| {
        if let Some(table) = ACTIVE.get() {
            table.refused(slot, reason);
        }
    });
    busbar_plugin_sdk::host_side::host_vt::set_log_sink(log_sink);
    busbar_plugin_sdk::host_side::host_vt::set_log_level(
        match tracing::level_filters::LevelFilter::current() {
            tracing::level_filters::LevelFilter::OFF => 0,
            tracing::level_filters::LevelFilter::ERROR => 1,
            tracing::level_filters::LevelFilter::WARN => 2,
            tracing::level_filters::LevelFilter::INFO => 3,
            tracing::level_filters::LevelFilter::DEBUG => 4,
            _ => 5,
        },
    );
    Ok(())
}

fn log_sink(slot: Option<u32>, level: u32, error: u32, msg: &str) {
    let Some(rec) = slot
        .zip(ACTIVE.get())
        .and_then(|(slot, table)| table.record(slot))
    else {
        return;
    };
    let shown = busbar_plugin_sdk::host_side::scrub::fail_text(&rec.scrub, msg);
    let code = rec
        .errors
        .resolve(error, &rec.undeclared_warned)
        .map(|c| c.to_string());
    let (kind, instance, code) = (rec.kind as u32, &*rec.name, code.as_deref().unwrap_or(""));
    match level {
        1 => tracing::error!(kind, instance, code, "{shown}"),
        2 => tracing::warn!(kind, instance, code, "{shown}"),
        3 => tracing::info!(kind, instance, code, "{shown}"),
        4 => tracing::debug!(kind, instance, code, "{shown}"),
        _ => tracing::trace!(kind, instance, code, "{shown}"),
    }
}

fn not_this_kind() -> OpenError {
    OpenError::Call(CallError::Fault(
        busbar_plugin_sdk::fail::FaultReason::BadInstance,
    ))
}

fn metric_sink(
    kind: KindCode,
    name: &str,
    metrics: &[MetricInfo],
) -> Result<Option<Arc<busbar_ports::metric::InstanceMetrics>>, OpenError> {
    let Some(recorder) = busbar_ports::metric::installed() else {
        return Ok(None);
    };
    let keys: Vec<Vec<&str>> = metrics
        .iter()
        .map(|m| m.label_keys.iter().map(|k| &**k).collect())
        .collect();
    let decls: Vec<busbar_ports::metric::MetricDecl<'_>> = metrics
        .iter()
        .zip(&keys)
        .map(|(m, keys)| busbar_ports::metric::MetricDecl {
            id: m.id,
            kind: m.kind,
            name: &m.name,
            label_keys: keys,
        })
        .collect();
    recorder
        .open_sink(kind, name, &decls)
        .map(Some)
        .map_err(|why| {
            OpenError::Unknown(format!(
                "{} `{name}` declared metrics the recorder refuses: {why:?}",
                kind.word()
            ))
        })
}

fn secret_handles(v: SecureJsonView<'_>, out: &mut Vec<u32>) {
    match v.kind() {
        JsonKind::Object => {
            if let Some(n) = v.get("$secret").and_then(SecureJsonView::as_u64) {
                out.extend(u32::try_from(n));
            } else {
                v.members().for_each(|(_, v)| secret_handles(v, out));
            }
        }
        JsonKind::Array => v.items().for_each(|v| secret_handles(v, out)),
        _ => {}
    }
}

#[cfg(test)]
mod endpoint_decode_tests {
    use super::*;
    use busbar_plugin_sdk::records::{Reply, Writer};

    const NAME: &str = "store-x";

    fn flags(tls: u32, class: u32) -> u32 {
        tls | (class << 16)
    }

    fn answer(endpoints: &[(u32, u32, &[u8])]) -> Reply {
        let mut out = Reply::new();
        out.put_text(tag::TEXT, "a record of another tag is not an endpoint")
            .expect("the test answer fits");
        for &(op, flags, dest) in endpoints {
            out.put_pod_tail(tag::ENDPOINT, &EndpointRec { op, flags }, dest)
                .expect("the test answer fits");
        }
        out
    }

    fn invalid(endpoints: &[(u32, u32, &[u8])]) -> String {
        match decode_endpoints(answer(endpoints).as_bytes(), NAME) {
            Err(OpenError::Config { code, text, .. }) => {
                assert_eq!(code, refused::R_CONFIG, "{text}");
                assert!(
                    text.starts_with("store-x: the plugin declared an invalid ENDPOINT ("),
                    "the refusal names the instance: {text}"
                );
                text
            }
            other => panic!("an invalid ENDPOINT refuses CONFIG, got {other:?}"),
        }
    }

    #[test]
    fn bad_endpoint_records_are_invalid() {
        let db = flags(need_flag::TLS_REQUIRED, egress::OPERATOR_INFRASTRUCTURE);
        let collector = flags(need_flag::TLS_NONE, egress::LOOPBACK_ALLOWED);
        let decoded = decode_endpoints(
            answer(&[
                (op::OPEN, db, &b"db.internal:5432"[..]),
                (
                    op::FETCH,
                    collector,
                    &b"http://127.0.0.1:4318/v1/traces"[..],
                ),
            ])
            .as_bytes(),
            NAME,
        )
        .expect("two well-formed endpoints decode");
        assert_eq!(
            decoded,
            vec![
                DeclaredEndpoint {
                    op: op::OPEN,
                    flags: db,
                    dest: "db.internal:5432".into(),
                },
                DeclaredEndpoint {
                    op: op::FETCH,
                    flags: collector,
                    dest: "http://127.0.0.1:4318/v1/traces".into(),
                },
            ],
            "in answer order, as declared"
        );

        let sixteen = [(op::OPEN, db, &b"h:1"[..]); 16];
        assert_eq!(
            decode_endpoints(answer(&sixteen).as_bytes(), NAME)
                .expect("sixteen endpoints decode")
                .len(),
            16
        );
        let seventeen = [(op::OPEN, db, &b"h:1"[..]); 17];
        assert!(invalid(&seventeen).contains("more than 16"));

        let longest = [b'a'; 2_048];
        assert_eq!(
            decode_endpoints(answer(&[(op::OPEN, db, &longest[..])]).as_bytes(), NAME)
                .expect("a 2,048-byte dest decodes")
                .len(),
            1
        );
        let over = [b'a'; 2_049];
        assert!(invalid(&[(op::OPEN, db, &over[..])]).contains("dest over 2,048 bytes"));
        assert!(invalid(&[(op::OPEN, db, &b"\xff\xfe:1"[..])]).contains("dest not UTF-8"));

        for unknown in [0, 2, 0xFF, u32::MAX] {
            assert!(
                invalid(&[(unknown, db, &b"h:1"[..])]).contains("(op)"),
                "op {unknown}"
            );
        }

        for class in egress::LOOPBACK_ALLOWED + 1..=15 {
            let bad = flags(need_flag::TLS_REQUIRED, class);
            assert!(
                invalid(&[(op::OPEN, bad, &b"h:1"[..])]).contains("(flags)"),
                "class {class}"
            );
        }
        for stray in [0x200, 0x10, 1 << 20, 1 << 31] {
            assert!(
                invalid(&[(op::FETCH, db | stray, &b"https://h/"[..])]).contains("(flags)"),
                "bit {stray:#x}"
            );
        }
    }
}

#[cfg(test)]
#[path = "tests/transport_endpoint_tests.rs"]
mod transport_endpoint_tests;

#[cfg(test)]
#[path = "tests/error_book_declared_tests.rs"]
mod error_book_declared_tests;

mod facts;
pub mod plane_sections;
pub use facts::PublicSettings;

#[cfg(test)]
mod needs_tests;

#[cfg(test)]
mod signer_tests;

#[cfg(test)]
mod legacy_class_tests;

#[cfg(test)]
mod health_sink_tests;

#[cfg(test)]
mod breaker_tests;

#[cfg(test)]
mod fault_class_tests;

#[cfg(test)]
mod probe_tests;

#[cfg(test)]
mod open_answer_tests;

#[cfg(test)]
mod reopen_tests;

#[cfg(test)]
mod route_auth_tests;

#[cfg(test)]
mod core_written_tests;

/// Private-reach CHECK endpoint authorization, audit sink, and `--validate` notes.
pub mod operator_hosts;

#[cfg(test)]
mod operator_hosts_tests;

#[cfg(test)]
mod operator_hosts_ref_tests;

#[cfg(test)]
mod image_hang_tests;

#[cfg(test)]
mod streak_tests;

/// Auth instance browser-login origin pinning, `--validate` notes, and generation diffs.
pub mod authorization;

#[cfg(test)]
mod authorization_tests;

#[cfg(test)]
mod declined_tests;

/// Shared describe path for admission and inspection; `cross` invokes `Admitted::describe` or `Opened::describe`.
pub(crate) fn describe_with(
    slots: &Arc<SlotTable>,
    max_out: usize,
    identity: &str,
    kind: KindCode,
    cross: impl FnOnce(
        &mut busbar_plugin_sdk::ffi::host::OutLease,
    ) -> busbar_plugin_sdk::ffi::raw::Status,
) -> Result<(Described, KindItems), Refusal> {
    let named = |r: Refusal| r.named(identity);
    let lease = slots.alloc(
        SlotRecord {
            kind,
            name: Arc::from(identity),
            scrub: Arc::new(Scrub::new()),
            errors: &ErrorBook::None,
            undeclared_warned: AtomicBool::new(false),
        },
        &crate::watchdog::describe_row(),
    );
    lease.own_by_image();
    let mut buf = BufQueues::global().acquire(max_out);
    let status = entry::guard(lease.slot(), ENTRY_DESCRIBE, &mut buf, cross).ok_or_else(|| {
        named(Refusal::new(
            RefusalCode::DescribeInvalid,
            "describe",
            "the entry stack is full",
            "a describe entry",
        ))
    })?;
    if !lease.is_live() {
        return Err(named(Refusal::new(
            RefusalCode::DescribeInvalid,
            "describe.ceiling",
            "the describe entry passed its ceiling",
            "an answer within 5 s",
        )));
    }
    let answer = Answer::parse(status, buf.bytes()).map_err(|reason| {
        named(Refusal::new(
            RefusalCode::DescribeInvalid,
            "describe",
            format!("{reason:?}"),
            "a well-formed describe answer",
        ))
    })?;
    if !answer.is_ok() {
        return Err(named(Refusal::new(
            RefusalCode::DescribeInvalid,
            "describe",
            format!("status {}", status.0),
            "OK",
        )));
    }
    let described = chains::decode_described(kind, answer.records()).map_err(named)?;
    let kind_items = decode_kind_items(&described, answer.records(), identity).map_err(named)?;
    Ok((described, kind_items))
}

#[cfg(any(unix, windows))]
pub(crate) fn inspect_checks(identity: &str, described: &Described) -> Result<(), Refusal> {
    let declared: Vec<(u64, u64)> = described
        .items
        .iter()
        .filter(|(t, _)| *t == tag::D_CEILING)
        .filter_map(|(t, b)| {
            let rec = busbar_plugin_sdk::records::Rec { tag: *t, body: b };
            rec.pod::<CeilingRec>().ok().map(|c| (c.method, c.micros))
        })
        .collect();
    let blocking = described.kind == KindCode::Store
        && described.facts & busbar_plugin_sdk::kinds::store::store::F_BLOCKING_FILE != 0;
    crate::watchdog::ceiling_row(&declared, blocking)
        .map(drop)
        .map_err(|have| Refusal {
            code: RefusalCode::DescribeInvalid,
            field: "describe.ceiling",
            plugin: Some(Box::from(identity)),
            have,
            want: "one CeilingRec per kind method bit 0..=55 or CEIL_OPEN".to_owned(),
            link: None,
        })
}

impl Registry {
    fn ledger_door(
        &self,
        kind: KindCode,
        name: &str,
        described: &Described,
    ) -> Option<Arc<busbar_ports::ledger::InstanceLedger>> {
        let things = described.ledger_things();
        (!things.is_empty()).then(|| {
            Arc::new(busbar_ports::ledger::InstanceLedger::new(
                kind,
                name,
                things,
                self.ledger.clone(),
            ))
        })
    }
}
