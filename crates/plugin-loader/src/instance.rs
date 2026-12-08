// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The MIN-3 registry: admitted plugins, the instance and slot tables, error books, boot plan (IF §11.2, round 31
//! §47, round 34 §50, round 35 §51). W1-L2. The 1.5 `PluginRegistry` stays in `registry.rs`.
//!
//! Landed here: `Registry::new` over the moved `ConfigBinder` (R7b), the admitted-image table and its add-time
//! checks (NameConflict over identities and `former_names`, D_ERRORS into an `ErrorBook`, the §10.6 clamp row),
//! `take_settled`, `ephemeral_stores`, `described`, the `SlotTable`/`SlotLease` slot records (safe Rust: an
//! `ArcSwapOption` holds the record and the lease holds its table, so no `UnsafeCell` and no `unsafe impl`), the
//! ENDPOINT decode and the check-time transport verdict (BUSBAR-3160/3163, R7a `check_endpoints`). The entries
//! themselves run through `entry::guard` (describe) and the driver (every open step takes the same guard); the
//! chains are in `chains.rs`, the kind ports built over them are the `open_<kind>` methods here.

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

/// The real native auth instance's settled limits and method table, retained at open, and (INTERFACE-MOVE row 26)
/// the origins its browser login may be sent to for the generation.
pub struct AuthOpening {
    pub port: Arc<dyn AuthPort>,
    pub limits: InstanceLimits,
    pub methods: u64,
    pub authorization: authorization::AuthorizationOrigins,
}

/// Admission and description, before any binder, Needs or instance exists (HOST M3a).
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
    /// The admitted image that already answers to `word` (its identity or a `former_names` word), and who vouched
    /// for it: the other claimant a `NameConflict` refusal's word names.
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
    /// `add` after its describe ran: every check that reads only the decoded describe. NameConflict first (the
    /// identity and each `former_names` word against every admitted identity and word), then D_ERRORS into the
    /// image's `ErrorBook` (a bad list admits the image with `ErrorBook::Refused`, never a refusal), then the
    /// §10.6 ceiling row (a clamp is logged once here; a CeilingRec naming no entry is DescribeInvalid).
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
        // D_RESOLVES_OFFLINE lets core resolve this image's references at --validate and config time, earlier
        // than any dropped-in code may touch secret material: only an image compiled into the signed shipped
        // binary may state it.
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
        // E01-C4 (NEEDS ARCH-E01 385 b): an unqualified 1.5.5 lane belongs to the ONE plane that declares any
        // D_LEGACY_CLASS, so a second plane image declaring one is refused here, where every admitted image is seen.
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
                // The variants with no data are constants: only a declared book is leaked (bounded per declaring
                // image, as `ErrorBook` states), never one per admission of an image that declares none.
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

    /// Round 6: also runs the plugin's describe once (cold, `EntryOwner::Image`, round 14: its own leased watchdog
    /// slot with the fixed describe row, refused `DescribeInvalid` "describe.ceiling" if the watchdog marked it; round 10:
    /// inline under `entry::guard` on the calling thread) and keeps the `Described`; a secret plugin's D_SUGAR items are decoded here
    /// (`secret::decode_sugars`) so `sugars()` is complete before any config is bound. Round 9: refuses
    /// `NameConflict` (§4.3) when the plugin's identity or a `former_names` word (§7.1) equals an already-admitted
    /// plugin's identity or word; the generic `module:` match resolves identity, then words.
    /// **Round 34 (PLUGIN-ERROR-CODES §2.2-§2.4):** in the same describe pass it decodes D_ERRORS and builds the
    /// image's `ErrorBook` (below), on both load paths. A bad declaration (more than one D_ERRORS item; a
    /// body empty, odd or over 512 bytes; a number 0 or above 9999; numbers not strictly ascending; an identity that cannot
    /// form a code) admits the image with `ErrorBook::Refused` (never a `Refusal`, never DescribeInvalid; a store or gate
    /// hook still serves, boot continues): the image runs without error codes. The check runs before any allocation. A
    /// malformed describe frame stays DescribeInvalid. An image without D_ERRORS gets `ErrorBook::None` and no identity
    /// check.
    pub fn admit(&mut self, admitted: Admitted) -> Result<(), Refusal> {
        let identity = admitted.identity().to_owned();
        let (header, kind) = (admitted.plugin(), admitted.kind());
        let host = self.host;
        let (described, kind_items) =
            describe_with(&self.slots, self.ceilings.max_out, &identity, kind, |out| {
                header.describe(host, out)
            })?;
        // A signed native statement states this image's own describe, byte for byte, or the image
        // is not the one its manifest describes to every reader that does not open it.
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
                // The positions a native image declares are its describe's: the registry row of these
                // bytes answers them (`PluginRows::secret_slots`, `reference_slots`).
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
    /// The `.`-joined settings paths the admitted image with this identity declares under `wanted`
    /// (D_SECRET_PATH or D_REF_PATH) in its describe, in describe order, as a Statement's slots read;
    /// empty for an unknown identity. A linked image has no archive digest the registry rows key its
    /// declared positions by (`PluginRows::secret_slots`), so they are read here, of the same describe.
    pub fn declared_paths(&self, identity: &str, wanted: u16) -> Vec<String> {
        self.entries
            .iter()
            .find(|entry| entry.identity.as_ref() == identity)
            .map(|entry| {
                entry
                    .described
                    .paths(wanted)
                    .filter_map(crate::cold::rows::settings_path)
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
    /// Round 6: every admitted secret plugin's declared shorthands, in admission order. The kernel feeds them to
    /// `busbar_contract::secret_ref::Sugars::declare` (which refuses core words, duplicate words and duplicate
    /// roles) and hands the resulting `Sugars` to the binder (§12.7) and to its own config-section parsing.
    pub fn sugars(&self) -> &[SugarDecl] {
        &self.sugars
    }

    /// Round 11: per admitted auth image, its identity and its D_OUTBOUND_STYLE words (decoded at `add`), in
    /// admission order. Read only to build the STYLES frame the helper's `config::resolve_styles` consumes
    /// (round 13, §12.10 item 3, §12.18).
    pub fn outbound_styles(&self) -> Vec<(&str, Vec<&str>)> {
        self.texts(
            KindCode::Auth,
            busbar_plugin_sdk::auth::tag::D_OUTBOUND_STYLE,
        )
    }

    /// 1.6 growth (E01, D_STYLE_SCHEMA): the JSON Schema of one outbound style's binding settings, as the admitted
    /// auth image `identity` declared it (checked at `add`); `None` when it declared none or the pair is unknown.
    /// Core forwards a binding's settings keys from this schema, never from a style table of its own.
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

    /// Round 22: the D_STYLE_FLAGS mask (`auth::STYLE_*`) an admitted auth image declared for one of its styles
    /// (decoded at `add`; 0 when it declared none or the pair is unknown). Read only by K6 when it resolves a
    /// binding's credential mode and O_SCOPE (§12.18 "credential mode").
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

    /// Round 12: the identities of admitted **first-party** (`Signer::first_party`) store images whose describe
    /// facts carry `store::FB_EPHEMERAL`, in admission order. Read only by K9's absent-store rule (§12.10 item 1;
    /// MIGRATE-ON-BOOT r15 §3 1d); an image busbar does not vouch for is never listed, however it arrived.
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

    /// Round 12: per admitted hook image, its identity and its D_WORD words (§8.4), in admission order. Read
    /// only by the kernel's strategy resolution (§12.25).
    pub fn hook_words(&self) -> Vec<(&str, Vec<&str>)> {
        self.texts(KindCode::Hook, busbar_plugin_sdk::hook::tag::D_WORD)
    }

    /// Round 12: per issued-credential kind any admitted auth image declares (D_ISSUED_KIND), the shape its
    /// D_ISSUED_SHAPE item states (§8.3), decoded at `add`. Read only by issued credentials (§12.8).
    pub fn issued_shapes(&self) -> Vec<(&str /* issued kind */, IssuedShape)> {
        self.issued
            .iter()
            .map(|(kind, shape)| (&**kind, shape.clone()))
            .collect()
    }

    /// Round 13: per admitted plane image, its identity and its D_PROVIDER_SCHEMA text (§8.6 provider keys),
    /// decoded at `add`. Read only by the kernel's provider-entry validation at config load.
    pub fn provider_schemas(&self) -> Vec<(&str, &str)> {
        self.texts(
            KindCode::Plane,
            busbar_plugin_sdk::plane::tag::D_PROVIDER_SCHEMA,
        )
        .into_iter()
        .filter_map(|(identity, texts)| texts.first().map(|schema| (identity, *schema)))
        .collect()
    }

    /// The image entry the generic `module:` match resolves: identity first, then `former_names` words.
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

    /// The canonical identity of the admitted image the operator's `module` word names (identity, then a
    /// `former_names` word), or None when no admitted image answers to it.
    pub fn identity_of(&self, module: &str) -> Option<String> {
        self.resolve_module(module)
            .map(|(identity, _, _)| identity.to_owned())
    }

    /// Who vouched for the admitted image with this verified identity (the admin view's publisher, verdict and
    /// proof; DES-NATIVE-FIRST-PARTY r3 §2.5). None for an unknown identity.
    pub fn signer(&self, identity: &str) -> Option<&crate::admit::Signer> {
        self.entries
            .iter()
            .find(|e| &*e.identity == identity)
            .map(|e| &e.signer)
    }

    /// Whether the image with this identity is compiled into this build. False for an unknown identity.
    pub fn linked(&self, identity: &str) -> bool {
        self.signer(identity)
            .is_some_and(crate::admit::Signer::compiled_in)
    }

    /// Whether the image with this identity is linked or verified against an embedded release key. False for
    /// an unknown identity (fail closed, PRD-5).
    pub fn first_party(&self, identity: &str) -> bool {
        self.signer(identity)
            .is_some_and(crate::admit::Signer::first_party)
    }

    /// Whether the image with this identity is linked or carries any verified `Trusted` verdict; never
    /// `Allowed`. False for an unknown identity.
    pub fn trusted(&self, identity: &str) -> bool {
        self.signer(identity)
            .is_some_and(crate::admit::Signer::trusted)
    }

    /// Whether a value the image with this identity produces may name operator reach (R1 point 3): the
    /// capability of the signer its admission stored ([`crate::admit::Signer::may_name_operator_reach`]),
    /// read in this one place. False for an unknown identity.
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
    /// Admitted images in admission order (identity unique, `former_names` words unique across all of them).
    pub(crate) images: Images,
    /// Runtime instance ids (never 0, never reused).
    pub(crate) ids: Arc<crate::process::InstanceIds>,
    /// The config each open instance was last opened with, by (kind, configured name), for `reconfigure`.
    applied: Mutex<HashMap<(KindCode, Box<str>), Applied>>,
    /// Round 31: each instance's settled answer from its last `open`, by configured name, until taken once.
    settled: Mutex<HashMap<Box<str>, Settled>>,
    /// LEGACY-KEYFILE-MARKER r2 section 3: the marked D_SECRET_PATH pointers of an instance's next converting open.
    legacy: Mutex<HashMap<Box<str>, Vec<Box<str>>>>,
    /// PLUGIN-FAULT-POLICY v3, N3 point 3: this generation's own breaker source ([`Self::set_breaker_cfgs`]): every lease
    /// this registry reserves takes its cell from it, so a candidate's cells never reach the process's installed
    /// source ([`SlotTable::set_breaker_cfgs`]) before it is published.
    breaker_cfgs: OnceLock<BreakerCfgs>,
    /// SDK rc.2: core's ledger channel, the one every ledger door this registry makes sends its rows down
    /// ([`Self::with_ledger`]); `None`: a host with no core ledger, whose rows reach no sink.
    ledger: Option<busbar_ports::ledger::LedgerTx>,
}

/// One admitted image as `add` left it: the verified identity, its `former_names` words, whether it is
/// compiled in, the describe facts, its leaked error book and the §10.6 ceiling row every slot of it gets.
#[derive(Clone)]
pub(crate) struct ImageEntry {
    pub(crate) identity: Arc<str>,
    former_names: Vec<Box<str>>,
    /// Who vouched for this image in its admission (DES-NATIVE-FIRST-PARTY r3 §2.3): `linked`, `first_party`
    /// and `trusted` are all read from it, so they cannot disagree.
    signer: crate::admit::Signer,
    pub(crate) described: Described,
    pub(crate) errors: &'static ErrorBook,
    pub(crate) ceilings: [u32; 64],
    /// The header and image `add` admitted (None only for an entry a unit test built by hand).
    pub(crate) header: Option<busbar_plugin_sdk::ffi::image::Admitted>,
    pub(crate) image: Option<Arc<Image>>,
    /// The ADDED items of its kind the image may state and receive (`Admitted::additions`, row 24 C), set by
    /// `admit` from its stamp's revision. An entry built without an admission (a unit test) states none.
    pub(crate) additions: busbar_plugin_sdk::versions::Additions,
}

/// The D_STYLE_FLAGS bits an auth image may state by its revision (row 24 C): STYLE_CHALLENGE (auth revision 2,
/// H-OUTBOUND-AUTHZ) from an image built below it is a bit that image cannot know, so it reads as not stated and the
/// binding keeps today's behaviour (connect before any dial); every other bit is BASE.
fn challenge_known(entry: &ImageEntry) -> u64 {
    if entry.additions.revision() >= busbar_plugin_sdk::auth::STYLE_CHALLENGE_SINCE {
        u64::MAX
    } else {
        !busbar_plugin_sdk::auth::STYLE_CHALLENGE
    }
}

/// The factory of the kernel seal the store adapter installs (one seal per `StoreAdapter::new`).
pub type StoreSeal =
    Arc<dyn Fn() -> Box<dyn busbar_contract::plugin::KernelSeal + Send + Sync> + Send + Sync>;

/// What `reconfigure` merges a push into: the config an instance was opened with and the last applied version.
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

/// `config_json` is the operator's config for this instance as core holds it (secret references with their
/// `module`, PEM CAs inline). The registry never passes it to the plugin: the binder rewrites it first.
/// identity = which admitted plugin (verified stamp name); name = the operator's instance name (the config
/// key, e.g. `planes.main`, `auth.outbound`), stable across restart, reconfigure and replicas, unique
/// per kind; every durable core state for the instance is keyed by (identity, name) (§10.3).
/// Trusted host intent, never inferred from plugin data or represented as an ABI flag.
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
    /// Round 8: parsed by the kernel from `limits` beside `module` (§12.22); `config_json` never contains it.
    pub limits: InstanceLimits,
    /// Round 14: core's top-level `public_url` (None = unset), the same value for every instance. The registry
    /// writes it only at a D_PUBLIC_URL_PATH a plane image declared (§12.7 core values); every other kind ignores it.
    pub public_url: Option<&'a str>,
    /// This plane instance's configured registrations whose resolved outbound binding uses the caller's
    /// connection, sorted by name. The registry writes the names only at its D_CALLER_UPSTREAMS_PATH.
    pub caller_upstreams: &'a [Box<str>],
    /// This plane's sorted, resolved own-mode scoped token-exchange registrations.
    pub token_exchange_upstreams: &'a [Box<str>],
    /// 1.6 growth: the auth facts core's configuration binds to this plane instance's routes
    /// (`busbar_kernel::auth::route_auth_facts`). Written only at a D_ROUTE_AUTH_PATH a plane image declared;
    /// None for every other kind and for an open that states none.
    pub route_auth: Option<&'a json::Value>,
    /// SDK rc.2 (money ruling): the operator's expectation per request of each ledger thing this plane instance
    /// declares (`<plane>.expected_units`), what core fills a hook's `CostTermRec.expected_units` and a budget
    /// reserve with. Never written into the plugin's settings. None for every other kind and for a plane block
    /// that writes none.
    pub expected_units: Option<&'a std::collections::BTreeMap<String, f64>>,
    /// H-OUTBOUND-AUTHZ §3.10: the instance's core-owned `private_reach`, parsed by the kernel from the key beside
    /// `module` (the instance-scoped analogue of a registration's `allow_private`); `config_json` never
    /// contains it. Empty (the default): no lift. Each entry must be a FETCH or OPEN origin the instance
    /// declares at `check` ([`judge_private_reach`]); the binder then lifts exactly those origins.
    pub private_reach: &'a [busbar_ports::binder::ReachOrigin],
}

#[derive(Clone)]
pub struct Ceilings {
    pub max_out: usize,
    pub max_out_store: usize,
    /// A plane's output ceiling: core's inbound body cap (`limits.request_body_max_bytes`), so a plane can
    /// answer with any body core accepted (v1.5.5). The registry takes the configured value
    /// ([`Registry::with_plane_max_out`]).
    pub max_out_plane: usize,
    pub sync_ceiling_us: u32,
    pub poll_ceiling_us: u32,
    pub cold_ceiling_us: u32,
    pub max_steps: u32,
}

impl Ceilings {
    /// The IF's defaults (§10.5, §10.6, §11.2): `max_out` 1 MiB (a store's 16 MiB, a plane's the unconfigured
    /// request body cap, 32 MiB), a sync method 50 ms, one poll 2 s, the cold entries 5 s, 10,000 driver steps.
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
    /// Round 35 (R7b): `ConfigBinder` is the loader's own trait (`crate::binder`), so `new` names it here.
    /// Images are already described; construction cannot admit or mutate an image.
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

    /// This registry's own breaker source: every lease it reserves from here on builds its cell from `cfgs`, and
    /// the process's installed source is left as it is (a candidate's cells come into force with it). Set once:
    /// false, and nothing changed, when already set.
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
        // PLUGIN-FAULT-POLICY v3: the image owns the lease until its open builds the instance (`SlotLease::adopt`).
        lease.own_by_image();
        Ok(PreparedInstance {
            owner: Arc::clone(&self.reservation_owner),
            spec: OwnedSpec::new(spec),
            id,
            kind,
            lease,
        })
    }

    /// The scrub set of the instance that owns watchdog slot `slot` (its slot record, §10.6): what custody
    /// registers every value it hands that instance in (§12.2 step 5). None: the slot is not live.
    pub fn scrub_of(&self, slot: u32) -> Option<Arc<Scrub>> {
        self.slots.scrub_of(slot)
    }

    /// M3: whether the image `module` names states `FMT_CHECK_SETTLES` in its D_FORMATS.
    fn check_settles(&self, module: &str) -> bool {
        self.images
            .entries
            .iter()
            .find(|e| &*e.identity == module)
            .and_then(|e| e.described.formats())
            .is_some_and(|f| f.flags & busbar_plugin_sdk::records::FMT_CHECK_SETTLES != 0)
    }

    /// D295: whether the image `module` names states `FMT_NARRATES` in its D_FORMATS (core calls `narrate` on no
    /// other image and refuses BOOT_LINE records from one).
    pub(crate) fn narrates(&self, module: &str) -> bool {
        self.images
            .entries
            .iter()
            .find(|e| &*e.identity == module)
            .and_then(|e| e.described.formats())
            .is_some_and(|f| f.flags & busbar_plugin_sdk::records::FMT_NARRATES != 0)
    }

    /// The image entry the generic `module:` match resolves: identity first, then `former_names` words.
    pub(crate) fn resolve_module(
        &self,
        module: &str,
    ) -> Option<(&str, &'static ErrorBook, &[u32; 64])> {
        let hit = self
            .images
            .entries
            .iter()
            .find(|e| &*e.identity == module)
            .or_else(|| {
                self.images
                    .entries
                    .iter()
                    .find(|e| e.former_names.iter().any(|w| &**w == module))
            })?;
        Some((&hit.identity, hit.errors, &hit.ceilings))
    }

    /// Round 31: an `open_<kind>` keeps its decoded settled answer for the caller's write-back.
    pub(crate) fn keep_settled(&self, name: &str, settled: Settled) {
        self.settled
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(Box::from(name), settled);
    }

    /// The check-time half of `check_endpoints`, after the DRY_RUN chain answered: decode the ENDPOINT records
    /// and judge them against the instance's `accept` (BUSBAR-3160/3163; §48, TRANSPORT-SECURITY-POLICY §3-§4).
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
        // OPERATOR-INFRASTRUCTURE R1 (a private-reach endpoint must be named by the settings the operator wrote)
        // needs the bind's reference resolution: the caller runs `judge_operator_reach` next, before the freeze.
        Ok(declared)
    }

    /// Round 6: every admitted secret plugin's declared shorthands, in admission order. The kernel feeds them to
    /// `busbar_contract::secret_ref::Sugars::declare` (which refuses core words, duplicate words and duplicate
    /// roles) and hands the resulting `Sugars` to the binder (§12.7) and to its own config-section parsing.
    pub fn sugars(&self) -> &[SugarDecl] {
        &self.images.sugars
    }

    /// Round 11: per admitted auth image, its identity and its D_OUTBOUND_STYLE words (decoded at `add`), in
    /// admission order. Read only to build the STYLES frame the helper's `config::resolve_styles` consumes
    /// (round 13, §12.10 item 3, §12.18).
    pub fn outbound_styles(&self) -> Vec<(&str, Vec<&str>)> {
        self.texts(
            KindCode::Auth,
            busbar_plugin_sdk::auth::tag::D_OUTBOUND_STYLE,
        )
    }

    /// 1.6 growth (E01, D_STYLE_SCHEMA): see [`Images::style_schema`].
    pub fn style_schema(&self, identity: &str, style: &str) -> Option<&str> {
        self.images.style_schema(identity, style)
    }

    /// Round 22: the D_STYLE_FLAGS mask (`auth::STYLE_*`) an admitted auth image declared for one of its styles
    /// (decoded at `add`; 0 when it declared none or the pair is unknown). Read only by K6 when it resolves a
    /// binding's credential mode and O_SCOPE (§12.18 "credential mode").
    pub fn style_flags(&self, identity: &str, style: &str) -> u64 {
        let Some(entry) = self
            .images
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

    /// Round 12: the identities of admitted **first-party** (`Signer::first_party`) store images whose describe
    /// facts carry `store::FB_EPHEMERAL`, in admission order. Read only by K9's absent-store rule (§12.10 item 1;
    /// MIGRATE-ON-BOOT r15 §3 1d); an image busbar does not vouch for is never listed, however it arrived.
    pub fn ephemeral_stores(&self) -> Vec<&str> {
        self.images
            .entries
            .iter()
            .filter(|e| {
                e.signer.first_party()
                    && e.described.kind == KindCode::Store
                    && e.described.facts & busbar_plugin_sdk::kinds::store::store::FB_EPHEMERAL != 0
            })
            .map(|e| &*e.identity)
            .collect()
    }

    /// Round 12: per admitted hook image, its identity and its D_WORD words (§8.4), in admission order. Read
    /// only by the kernel's strategy resolution (§12.25).
    pub fn hook_words(&self) -> Vec<(&str, Vec<&str>)> {
        self.texts(KindCode::Hook, busbar_plugin_sdk::hook::tag::D_WORD)
    }

    /// Round 12: per issued-credential kind any admitted auth image declares (D_ISSUED_KIND), the shape its
    /// D_ISSUED_SHAPE item states (§8.3), decoded at `add`. Read only by issued credentials (§12.8).
    pub fn issued_shapes(&self) -> Vec<(&str /* issued kind */, IssuedShape)> {
        self.images
            .issued
            .iter()
            .map(|(kind, shape)| (&**kind, shape.clone()))
            .collect()
    }

    /// Round 13: per admitted plane image, its identity and its D_PROVIDER_SCHEMA text (§8.6 provider keys),
    /// decoded at `add`. Read only by the kernel's provider-entry validation at config load.
    pub fn provider_schemas(&self) -> Vec<(&str, &str)> {
        self.texts(
            KindCode::Plane,
            busbar_plugin_sdk::plane::tag::D_PROVIDER_SCHEMA,
        )
        .into_iter()
        .filter_map(|(identity, texts)| texts.first().map(|schema| (identity, *schema)))
        .collect()
    }

    /// Allocate the instance id and watchdog slot (the slot record carries (kind, configured name, a fresh
    /// `Arc<Scrub>`) from this moment, so log attribution and custody's scrub registration work in open chains.
    /// Round 8: the record stays in the registry's slot table for its whole life and is owned through a
    /// `SlotLease`; the lease moves Image chain → Instance and is released only after the last entry that can log
    /// under that slot has returned (round 10: after the inline close in `Drop for Instance`, or after the inline
    /// cancel in a dropped Image chain's guard, §10.4, §10.5), so a slot is never reused while a close or cancel
    /// of its previous owner is still running); describe; check against the kind (CapUnknown/DescribeInvalid);
    /// `binder.bind(id, config, D_SECRET_PATH*, D_TRUST_PATH*, D_DEST_PATH*, D_REF_PATH*)` then (round 13)
    /// `binder.resolve_refs(id, bound)` (§12.7); then (round 14) write `s.public_url` at each D_PUBLIC_URL_PATH
    /// and (round 22) `s.caller_upstreams` at each D_CALLER_UPSTREAMS_PATH (§12.7 core values; refuse CONFIG if the operator's bag already held that position); open (driving NEEDs:
    /// the plugin's own `open`/`check` validates the settings against its D_SCHEMA; core carries no JSON Schema
    /// validator); wrap the result in the kind's port. Any failure after bind calls
    /// `binder.unbind(id)`. Reconfigure = open new, swap, drop old (R6); dropping the old instance unbinds it.
    /// Round 10: describe, migrate and open (every step of their chains), check and close run inline under
    /// `entry::guard` on the thread that drives them, exactly like request ops (I10, §10.7). No dropped-in image
    /// is ever dlclosed (I13), so no entry needs TLS sampling or a permanent worker: origin/dev ffi_thread.rs's
    /// stated hazard (a thread that armed a plugin TLS key exiting after the unmap) is closed by residency, not
    /// by routing, for every entry alike. `ffi_thread` keeps only `dlopen` and `name_still_loaded` (§11.1).
    /// The store adapter is the kernel's existing `PersistenceBackend` (busbar-contract persistence.rs:534),
    /// implemented directly over the proxy. There is no other store port.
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
            // PLUGIN-FAULT-POLICY v3: a store is probed by the core flusher's background clock call, never by a
            // request.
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
            // INTERFACE-MOVE row 26: the stated authorization endpoint, judged and pinned once, here.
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
            // SDK rc.2: the operator's expectations of the plane's ledger things (the plane states none).
            if let Some(expected) = spec.expected_units {
                describe.usage_classes =
                    busbar_ports::plane::with_expected(&describe.usage_classes, expected)
                        .map_err(|why| OpenError::Unknown(format!("{}.{why}", spec.name)))?;
            }
            // The ADDED plane items this image may state, from its admission (row 24 C).
            let additions = self
                .entry_of(spec.identity)
                .map_or(busbar_plugin_sdk::versions::Additions::NONE, |entry| {
                    entry.additions
                });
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

    /// DRY_RUN open (`--validate`, admin config check). Async because it drives an open chain whose NEEDs await
    /// (round 10: its steps run inline, §10.5); `--validate` awaits it on its own runtime.
    pub fn check(&self, s: &InstanceSpec<'_>) -> BoxFut<'_, Result<(), OpenError>> {
        let endpoints = self.check_endpoints(s);
        Box::pin(async move { endpoints.await.map(drop) })
    }

    /// Round 35 (R7a): the same DRY_RUN chain as `check`, returning the decoded ENDPOINT records (≤ 16, in answer
    /// order) after the same validation and `transport_verdict` refusals. `check` is this call mapped to `()`.
    pub fn check_endpoints(
        &self,
        s: &InstanceSpec<'_>,
    ) -> BoxFut<'_, Result<Vec<DeclaredEndpoint>, OpenError>> {
        // `--validate` opens no secret source: a private-reach host only a secret reference names is judged at open.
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
            // Ruling 3 (M17, BUSBAR-3180): a store image that does not declare `FB_ATOMIC_COMMIT` is refused from
            // its describe facts here, before its dry run, so `--validate` refuses what the open would.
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

    /// D295: the sessionless pre-open `narrate` call on the plane `s` names: its bag bound as `check` binds it,
    /// with `lanes` (each lane's name and the base URL core holds for it; userinfo is stripped here, so the plane
    /// never sees it). Returns the boot lines in the order the plane wrote them. An image whose D_FORMATS does not
    /// state `FMT_NARRATES` is not called and narrates nothing.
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

    /// 1.6 growth (`auth::tag::D_JUDGE_CREDENTIAL`): whether the admitted auth image `identity` states that its
    /// `check` judges `style`'s credential at config time.
    pub fn judges_credential(&self, identity: &str, style: &str) -> bool {
        self.images.entries.iter().any(|e| {
            e.described.kind == KindCode::Auth
                && &*e.identity == identity
                && e.described.items.iter().any(|(t, b)| {
                    *t == busbar_plugin_sdk::auth::tag::D_JUDGE_CREDENTIAL && b == style.as_bytes()
                })
        })
    }

    /// 1.6 growth, the pure config-time credential judgement (`--validate`): when the auth image `s.identity`
    /// names states D_JUDGE_CREDENTIAL for `style`, one DRY_RUN `check` over `s`'s bag with every D_SECRET_PATH
    /// node resolved through `refs` (bound as a D_REF_PATH node: the value as a JSON string, scrubbed from any
    /// text the image answers). `Ok(true)`: the image judged and accepted it; `Ok(false)`: it states no such
    /// item and was not called; `Err`: its refusal (`OpenError::Config` carries its text). Core reads nothing of
    /// the credential; no instance is built and the check makes no Need.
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

    /// Round 31 (owner ruling, §47): there is no `Registry::migrate`. The boot caller walks `BootPlan` (below) —
    /// 2a, 2b, 2c — calling `open_<kind>` for each step before the next step starts, identically for every plugin
    /// (257b: no plugin name, branch or table anywhere on this path), so every secret instance a store's open asks
    /// for through SECRET is already open. Every `open_<kind>` (boot, reload, admin install) binds the bag with
    /// `binder.bind_any` on an unstamped boot and `binder.bind` otherwise (§7.2, §12.7), decodes the optional
    /// CONFIG + CORE_CFG* after INSTANCE with `settled::decode_settled` (no schema validation: the plugin's
    /// answer is final), maps it and every CORE_CFG value back through core's reference map with
    /// `binder.unbind_refs`, and keeps the owned `Settled` for its caller's write-back (§7.2: step 5, step 5W, the
    /// reload path or the admin config store).
    /// REFUSED => `OpenError::Refused` naming the instance index and its configured module, with the plugin's
    /// scrubbed text (or core's own `migrate_admit` text, §5); what that means at boot, reload and admin install
    /// is §7.2's "Refusal" rule, and a reload or admin install refused R_CONFLICT LIVE_WRITER is §7.2's "Live
    /// instances" rule.
    pub fn take_settled(&self, name: &str) -> Option<Settled> {
        self.settled
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(name)
    }

    /// LEGACY-KEYFILE-MARKER r2 §3: the D_SECRET_PATH pointers of instance `name` whose slot carries its 1.5.5
    /// value, from the migration plan's side table (`busbar_migrate::Plan::legacy_marks`). The instance's next
    /// open takes them and must be converting: core checks each against the image's D_SECRET_PATH items, writes
    /// `"$migrated": {"legacy": [..]}` into the bound bag it hands `open`, and strips it from the settled answer.
    pub fn mark_legacy(&self, name: &str, pointers: &[&str]) {
        self.legacy
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(
                Box::from(name),
                pointers.iter().map(|p| Box::from(*p)).collect(),
            );
    }

    /// The marks [`Registry::mark_legacy`] left for instance `name`, once.
    pub(crate) fn take_legacy(&self, name: &str) -> Vec<Box<str>> {
        self.legacy
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(name)
            .unwrap_or_default()
    }

    /// Round 6, boot only: the r6 §3 step 2 order, computed generically. `instances[i]` is configured instance i
    /// with its kind; `deps` = the kernel's existing edges, `appbuild::bootstrap_dependency_names` (appbuild.rs:770),
    /// fed with every SecretRef the binder finds in the store's bag at **any** position (`bind_any` semantics,
    /// because a 1.x bag's older positions are undeclared on an unstamped boot) and in core's own sections that the store
    /// boot needs (the admin credential, signing key), each resolved to a configured secret instance through
    /// `Sugars`. 2a = those secret instances, then transitively the secret instances their own bags reference
    /// (depth ≤ 4; a cycle refuses CONFIG naming the instance indices), dependencies first; 2b = the store;
    /// 2c = every remaining instance kind by kind (secret, auth, hook, export, plane, transport), config order
    /// within a kind. Reads only kinds, configured names and SecretRefs: no plugin name (§15.8).
    pub fn boot_plan(
        &self,
        instances: &[(KindCode, InstanceSpec<'_>)],
        sugars: &busbar_contract::secret_ref::Sugars,
    ) -> Result<BootPlan, OpenError> {
        self.boot_plan_with_core(instances, sugars, &[])
    }

    /// `boot_plan` fed, as §11.2 says, with core's own sections the store boot needs (the admin credential, signing key,
    /// at-rest keys): `core_modules` is the `module` each of those references names (a configured secret
    /// instance's exact name, already bound under the read grammar). Each opens
    /// in 2a after the store's own, dependencies first; a missing instance refuses before the walk.
    /// Core is not an instance, so the frozen
    /// `boot_plan` signature has no place for them: this is its fed form and `boot_plan` is the `&[]` case.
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

    /// A pushed desired state (today's hook/plane `configure`): merge `patch` (a JSON object) into the stored
    /// config of instance `name` (absent fields keep their values), `check` it (a refusal is the NACK and
    /// nothing changes), then open the new instance and return it for the caller to swap in (R6). `version`
    /// ordering: a push older than the last applied one is acknowledged and not applied. Core-owned; no plugin
    /// has a configure method.
    pub fn reconfigure(
        &self,
        kind: KindCode,
        name: &str,
        patch: &[u8],
        version: u64,
    ) -> BoxFut<'_, Result<Reconfigured, OpenError>> {
        let (name, patch) = (name.to_owned(), SecureVec::from(patch));
        Box::pin(async move {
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

    /// The image entry the generic `module:` match resolves (identity first, then `former_names` words).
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

    /// The canonical identity of the admitted image the operator's `module` word names (identity, then a
    /// `former_names` word), or None when no admitted image answers to it.
    pub fn identity_of(&self, module: &str) -> Option<String> {
        self.resolve_module(module)
            .map(|(identity, _, _)| identity.to_owned())
    }

    /// Records the config an instance opened with, for `reconfigure` (the last applied version is kept).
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

    /// The configured secret instances `instances[at]`'s bag references at any position (`bind_any`: a 1.x bag's
    /// older positions are undeclared on an unstamped boot), by index. Reads only kinds, configured names and
    /// SecretRefs (no plugin name, §15.8). A module the registry does not know has no dependencies here: its
    /// own open refuses it.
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
        self.images
            .entries
            .iter()
            .find(|e| &*e.identity == identity)
            .map(|e| e.described.clone())
    }

    /// Every admitted image of `kind` with the UTF-8 bodies of its `tag` describe items, in admission order. A
    /// body that is not UTF-8 is skipped.
    fn texts(&self, kind: KindCode, tag: u16) -> Vec<(&str, Vec<&str>)> {
        self.images
            .entries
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

/// What core writes at one [`CORE_WRITTEN`] position.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CoreValue {
    /// The pull scopes core's metric producers declare (`producer_scopes`, a fact of the binary).
    ProducerScopes,
    /// Core's top-level `public_url`.
    PublicUrl,
    /// The auth facts core's configuration binds to the instance's routes.
    RouteAuth,
}

/// PUBLIC-URL-ECHO-PERSISTED (F1): THE positions core writes into an instance's bag with a value of its own
/// before every open, as (the kind that declares it, its describe tag, what a refusal calls it, the value).
/// [`Described::write_core_values`] writes them and [`Described::restore_core_values`] takes them back out of a
/// settled answer; both walk this list and no other, so a position added to the write is restored by the same
/// edit. The caller-mode upstream facts (D_CALLER_UPSTREAMS_PATH) keep their own write and restore.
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
    /// INTERFACE-MOVE row 17: the D_ENDPOINT_PATH positions of `items`, decoded and judged once at admission
    /// (`decode_described`) and kept; read through [`Described::endpoint_paths`].
    pub endpoint_paths: Box<[busbar_ports::codec::endpoint_paths::EndpointPath]>,
}

impl Described {
    /// Whether this secret image states D_RESOLVES_OFFLINE (validated at describe: one empty item).
    pub fn resolves_offline(&self) -> bool {
        self.kind == KindCode::Secret
            && self
                .items
                .iter()
                .any(|(t, _)| *t == busbar_plugin_sdk::secret::tag::D_RESOLVES_OFFLINE)
    }

    /// MIGRATE-INTERFACE M3: the image's D_FORMATS as it wrote it (`None` when the describe has none). Kept for the
    /// report and `--list-plugins`; core never judges a bag by it.
    pub fn formats(&self) -> Option<busbar_plugin_sdk::records::FormatsRec> {
        let (t, body) = self.items.iter().find(|(t, _)| *t == tag::D_FORMATS)?;
        busbar_plugin_sdk::records::Rec { tag: *t, body }.pod().ok()
    }

    /// INTERFACE-MOVE row 17 (row 13 folded in): the image's D_ENDPOINT_PATH positions in describe order, each with
    /// its purpose (`fetch` | `browser-redirect`), as admission decoded and judged them once (`decode_described`);
    /// never decoded again. Read at check time only. A browser login reads its `browser-redirect` ones.
    pub fn endpoint_paths(&self) -> &[busbar_ports::codec::endpoint_paths::EndpointPath] {
        &self.endpoint_paths
    }

    /// SDK rc.2: the ledger things this image declared (its D_LEDGER items, judged once by `decode_described`), in
    /// describe order: the only things its LEDGER rows may name.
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

    /// Where this image's registration-walk members sit in its block: its D_UPSTREAM_PATH pointers,
    /// unless they are provider-backed catalog members ([`Self::member_paths`]: a plane stating
    /// protocol words AND the provider schema the catalog judges them by, ROOT-TERM-CUT G4). A plane that
    /// states protocol words without a provider schema keeps its inline entries
    /// as registrations, so core strips its own keys (url, tls, allow_private, auth) from each
    /// before the plane reads it, as from an unnamed library entry (LINE-INLINE-CORE-KEYS).
    pub fn registration_paths(&self) -> impl Iterator<Item = &str> {
        let walks_registrations = !self.walks_provider_members();
        self.paths(busbar_plugin_sdk::plane::tag::D_UPSTREAM_PATH)
            .filter(move |_| walks_registrations)
    }

    /// Where a plane that states protocol words and a provider schema keeps its provider-backed members
    /// (its D_UPSTREAM_PATH pointers), for the provider catalog; none for any other image
    /// (ROOT-TERM-CUT G4).
    pub fn member_paths(&self) -> impl Iterator<Item = &str> {
        let walks_members = self.walks_provider_members();
        self.paths(busbar_plugin_sdk::plane::tag::D_UPSTREAM_PATH)
            .filter(move |_| walks_members)
    }

    /// Where this image keeps its member sets in its block: its D_GROUP_PATH pointers, in image
    /// order, whatever else it states.
    pub fn set_paths(&self) -> impl Iterator<Item = &str> {
        self.paths(busbar_plugin_sdk::plane::tag::D_GROUP_PATH)
    }

    /// Where this image keeps its members in its block: its D_UPSTREAM_PATH pointers, in image
    /// order, whatever else it states (unlike [`Self::member_paths`], which asks two more
    /// statements of it).
    pub fn all_member_paths(&self) -> impl Iterator<Item = &str> {
        self.paths(busbar_plugin_sdk::plane::tag::D_UPSTREAM_PATH)
    }

    /// The catalog reads this plane's members: it states protocol words (D_PROVIDER_PROTOCOL) and the provider
    /// schema (D_PROVIDER_SCHEMA) the catalog judges a member's plane-owned keys by.
    fn walks_provider_members(&self) -> bool {
        use busbar_plugin_sdk::plane::tag::{D_PROVIDER_PROTOCOL, D_PROVIDER_SCHEMA};
        self.paths(D_PROVIDER_PROTOCOL).next().is_some()
            && self.paths(D_PROVIDER_SCHEMA).next().is_some()
    }

    /// The values core hands an instance in its bag (§12.7 core values): every `CORE_WRITTEN` position the
    /// image declares (an export's pull scopes at D_SCOPES_PATH; a plane's `public_url` at D_PUBLIC_URL_PATH and,
    /// 1.6 growth, its route auth facts at D_ROUTE_AUTH_PATH) and a plane's caller-mode upstream names at each
    /// D_CALLER_UPSTREAMS_PATH. The same writes for the open and for a comparison against what the instance
    /// settled. A position the operator's config already holds is accepted only when it holds the identical value.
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
            // F4: the operator's own differing public_url there is a second answer to one fact.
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

    /// Each [`CORE_WRITTEN`] position this image declares (its own kind's, in list order) as (pointer, what a
    /// refusal calls it, which value, the value core writes there this open); the value is `None` where core
    /// has none to write (no top-level `public_url`, no route auth facts).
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

    /// PUBLIC-URL-ECHO-PERSISTED (F1): a core-written position is core's value, not the instance's bag. At every
    /// [`CORE_WRITTEN`] position the image declares, the settled answer may hold nothing, null or what the open
    /// held there (core's value, else the operator's own); another value refuses CONFIG naming the pointer, never
    /// the value. Then the position is put back to what the operator's bag held there (the key removed where he
    /// wrote none), as `restore_upstream_facts` does for D_CALLER_UPSTREAMS_PATH, so the write-back never carries
    /// a copy of core's value. A position whose parent the answer does not hold is left as answered: core's value
    /// cannot be in it (nothing of core's is written back), and the operator's own value there, if any, is gone by
    /// the instance's own conversion of its bag, which its schema and check judge like any other key it dropped.
    /// (`restore_upstream_facts` refuses that case instead; this restore needs no refusal to keep core's value
    /// out.) Whether `settled` changed.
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
            // The value the open held there: core's, else the operator's own.
            let held = |answer: SecureJsonView<'_>| match (&core, original) {
                (Some(core), _) => answer.same_value(core),
                (None, Some(original)) => answer.same(original),
                (None, None) => false,
            };
            if !answer.is_none_or(|answer| answer.is_null() || held(answer)) {
                // N1: with no core value there, the value the open held is the operator's own.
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
        facts.insert("caller_upstreams", names(callers));
        facts.insert("token_exchange_upstreams", names(exchanges));
        json::Value::from(facts)
    }

    /// A plane image's describe, decoded under the plane rules its admission already held it to
    /// (its routes, each with its stated admission and resource kinds), read before any instance
    /// opens. `None` for an image of another kind, or a describe those rules refuse.
    pub fn plane_describe(&self) -> Option<crate::adapters::plane::PlaneDescribe> {
        if self.kind != KindCode::Plane {
            return None;
        }
        let frame = chains::frame(&self.items);
        crate::adapters::plane::decode_describe(Records::new(&frame), self.methods, self.facts).ok()
    }

    /// An auth image's stated credential facts, decoded exactly as its adapter decodes them
    /// (`AuthAdapter::new`), read before any instance opens. `None` for an image of another kind, or a
    /// describe those decoders refuse.
    pub fn auth_stated(&self) -> Option<AuthStated> {
        if self.kind != KindCode::Auth {
            return None;
        }
        let frame = chains::frame(&self.items);
        let describe = Records::new(&frame);
        let carriers = crate::adapters::auth::decode_carriers(describe).ok()?;
        let challenge = crate::adapters::auth::decode_challenge(describe).ok()?;
        let cred_headers = crate::adapters::auth::header_carriers(&carriers);
        Some(AuthStated {
            cred_headers,
            carriers,
            challenge,
        })
    }
}

/// What an auth image states about the credentials it reads ([`Described::auth_stated`]).
pub struct AuthStated {
    /// The header fields it reads a credential from (`AuthPort::cred_headers`): the DC_FIELD of
    /// each header D_CARRIER, once each.
    pub cred_headers: Box<[Box<str>]>,
    /// D_CARRIER*.
    pub carriers: Box<[busbar_ports::auth::DeclaredCarrier]>,
    /// D_CHALLENGE, as the image states it.
    pub challenge: Option<Box<str>>,
}

/// The D_SCOPES_PATH value: `[{"scope": n, "path": "/.."}, ..]`, one per producer-declared pull scope.
fn producer_scopes() -> json::Value {
    let scopes = busbar_ports::export::PRODUCER_SCOPES
        .iter()
        .map(|s| {
            let mut scope = json::Map::new();
            scope.insert("scope", json::Value::from(s.scope));
            scope.insert("path", json::Value::from(s.path));
            json::Value::from(scope)
        })
        .collect::<Vec<json::Value>>();
    json::Value::from(scopes)
}

/// Indices into the `instances` slice given to `boot_plan`, in execution order, with the r6 phase of each.
pub struct BootPlan {
    pub steps: Vec<(u32 /* instance index */, BootPhase)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootPhase {
    StoreSecrets, /* 2a */
    Store,        /* 2b */
    Rest,         /* 2c */
}

// Round 29, the deployment point between 2b and 2c (L2, `registry.rs` +2; §5 `deployment`, §16.187). After the
// last `Store` step and before the first `Rest` step, the boot walk calls `host_vt::set_deployment(id)` with the
// id the kernel read or wrote (K-side, boot_identity.rs keep-once), then `Registry::check` once for every
// `StoreSecrets` and `Store` instance, in plan order, with the same `InstanceSpec`. Any `Err` refuses the boot
// exactly as a step-2c `open` refusal does (`OpenError::Refused` naming the instance index and module, the plugin's
// scrubbed text). Those instances keep running; nothing is re-opened. A plugin that binds to the install identity
// therefore sees `deployment_id()` None in its 2a/2b `check`/`open` and Some in this re-check, always before 2c.

/// Round 31: one instance's settled settings from its `open`, in operator form (secret references restored).
/// `core_cfg` fragments are filed by `config::file_core_cfg` into core's own sections (§12.10); `config_json`
/// replaces the bag. Taken once by the write-back (`take_settled`); core stores no version with it.
pub struct Settled {
    pub config_json: busbar_contract::secure::SecureVec,
    pub core_cfg: Vec<CoreCfg>,
    /// False when a converting open answered no CONFIG (#432): `config_json` is then the bag as bound, unchanged.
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

/// Round 8: one watchdog slot's record. The log sink and the watchdog map a slot to its `SlotCell`, never to an
/// Instance. Written only by `SlotTable::alloc`, under the table's cold mutex, while the slot is free (no lease,
/// so no entry runs under it and no log line can map to it); read without a lock by the log sink only for the slot
/// of a running entry (whose lease is held, so the record cannot change), and by `hung` under the mutex.
/// Round 34: `errors` = the owning image's book (set at `alloc`, so migrate/open render codes as an instance does);
/// `undeclared_warned` = the per-slot latch of the undeclared WARN, touched only on that path (a Relaxed load and,
/// only when false, a Relaxed store; no RMW, I5; two racing threads may print the WARN twice, which is harmless).
pub struct SlotRecord {
    pub kind: KindCode,
    pub name: Arc<str>,
    pub scrub: Arc<Scrub>,
    pub errors: &'static ErrorBook,
    pub undeclared_warned: AtomicBool,
}

/// Round 34 (PLUGIN-ERROR-CODES §2.5). One per admitted image, built in `Registry::add`, leaked once (images are
/// never unloaded, I13, so `'static` is exact and the leak is bounded: ≤ 512 bytes of numbers + one ≤ 64-byte
/// identity copy per declaring image).
pub enum ErrorBook {
    /// D_ERRORS accepted. `identity` passed `scan::error_identity` (re-checked here with a `debug_assert` and the
    /// same function, so no unchecked identity reaches a rendered code); `numbers` strictly ascending.
    Declared {
        identity: &'static str,
        numbers: &'static [u16],
    },
    /// D_ERRORS present and bad (§11.2 `add`): text renders with no code and no undeclared WARN.
    Refused,
    /// No D_ERRORS.
    None,
}

impl ErrorBook {
    /// The one rule for ERROR records and `log` numbers: 0 → None; n > 9999 (as `u32`) → not declared; `Declared`
    /// and `numbers.binary_search(&(n as u16))` hits → Some(code); `Declared` miss or `None` → not declared (None,
    /// and the first time per slot one WARN BUSBAR-6xxx "plugin error number not declared" `{number}`, attributed;
    /// no audit row, never FAULT); `Refused` → None, no WARN.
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

    /// The host's lookup of a number it raises itself (the disk lane's faults, IF 12.21): `Declared` and
    /// `numbers.binary_search(&n)` hits, with 0 < n ≤ 9999 → Some(code); everything else → None. Unlike `resolve`
    /// it touches no latch and writes no undeclared WARN: a number the image did not declare is not a plugin
    /// mistake here, and the caller still reports its fault without a code.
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

/// PLUGIN-ERROR-CODES §2.4: decode the image's D_ERRORS bodies into its book. `None` is a refused list: the image
/// is admitted without codes. Every check runs before any allocation. `identity` is `scan::error_identity` over
/// the stamp name, called only when the list itself was good.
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

/// Round 9: `add`'s NameConflict. The identity and each `former_names` word of the newcomer against every
/// admitted identity and word (and the newcomer's own identity against its words).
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

/// One ENDPOINT record a plugin's CHECK answer declared (§3, round 32), decoded and bounds-checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeclaredEndpoint {
    /// The need op the plugin will use: `op::OPEN` or `op::FETCH`.
    pub op: u32,
    /// The `NeedRec.flags` encoding: TLS bits 0..=3 and the egress class in bits 16..=19.
    pub flags: u32,
    /// The destination the plugin declared, at most `ENDPOINT_DEST_MAX` bytes of UTF-8.
    pub dest: Box<str>,
}

/// §3: the ENDPOINT records of a CHECK answer, in answer order. More than 16, a dest over 2,048 bytes or not
/// UTF-8, an op other than OPEN/FETCH, an egress above `LOOPBACK_ALLOWED`, the retired 0x200 or any other
/// stray flag bit is INVALID, which refuses CONFIG naming the instance.
/// MIGRATE-INTERFACE M3: CONFIG and CORE_CFG records in a check answer are accepted only from an image whose
/// D_FORMATS states `FMT_CHECK_SETTLES`; from any other they are refused (R_CONFIG).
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

/// D295: BOOT_LINE records are accepted only from an image whose D_FORMATS states `FMT_NARRATES`; from any other
/// they are refused (R_CONFIG).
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

/// D295: where core shows one boot line a plane narrated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BootLineKind {
    /// A line core writes to stderr at boot.
    Stderr,
    /// An info event core logs at boot.
    Info,
}

/// D295: one boot line of a `narrate` answer, decoded and checked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootLine {
    pub kind: BootLineKind,
    pub text: Box<str>,
}

/// D295: the BOOT_LINE records of a `narrate` answer, in answer order. Any other record, a kind other than
/// BOOT_LINE_STDERR or BOOT_LINE_INFO, a nonzero `_r` or a line that is not UTF-8 refuses CONFIG naming the
/// instance.
pub(crate) fn decode_boot_lines(answer: &[u8], name: &str) -> Result<Vec<BootLine>, OpenError> {
    let invalid = |why: &str| boot_line_refusal(format!("{name}: narrate {why}"));
    let mut lines = Vec::new();
    // The records are read by the sdk (`read_boot_lines`); core words the refusal.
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

/// D295: `url` as core shows it to a plane: any `userinfo@` in its authority dropped, as the two pieces either
/// side of it (written back to back, never joined into a fresh string).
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
    // The records are read by the sdk (`read_endpoints`); core refuses a destination holding userinfo.
    busbar_plugin_sdk::host_side::codec::check::read_endpoints(answer, &mut |endpoint| {
        // PLUGIN-URL-CREDENTIAL: refused here, before any judgement that prints the destination.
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

/// The host a declared dest names, for the printed `verify: pin` match: a FETCH URL's authority, `host:port` without
/// its port, `[v6]:port` as `[v6]`; a `unix:` path is returned whole.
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

/// BUSBAR-3160 (TRANSPORT-SECURITY-POLICY §6, "the exact boot refusal"): the frame core prints for a declared
/// endpoint that would be dialled without TLS, with the one line that accepts it. `<config path>` is not known
/// here, so the line is placed "in the `<instance>` block of your configuration".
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

/// BUSBAR-3160/3161/3163: judge every declared endpoint with `transport_verdict`, then refuse an acceptance none
/// of the declared endpoints needs (only when at least one was declared; with none the acceptance is kept).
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
        // KA-F34 (security): a declared endpoint on a cloud metadata host is refused at open, for every plugin
        // alike, as the connector's endpoint check refuses it at dial; no setting admits one.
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

/// H-OUTBOUND-AUTHZ §3.10: every `private_reach` entry of the instance must be the origin of a FETCH or OPEN endpoint
/// it declares at `check` (its exact authority and secure flag, as the dial locates it), else the configuration
/// is refused (BUSBAR-3166) naming the instance, its module and the entry, before any open. An entry is the
/// operator's own word, so it is printed; a declared destination is not.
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

/// Round 14: one slot's state word and §10.6 ceiling row are `busbar_plugin_sdk`'s `SlotCell` (the abi crate
/// owns the type because the host-side `Instance` reaches it). The registry's table keeps one `Arc<SlotCell>` per
/// leased slot and hands the same `Arc` to the lease and then to the `Instance`, so the watchdog's quarantine and
/// the instance's `is_live` read one word.
pub use busbar_plugin_sdk::host_side::driver::SlotCell;

/// PLUGIN-FAULT-POLICY v3: each instance's one breaker cell, mirrored into its slot's state word.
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

/// One slot of the table: the cell, the record and the breaker of its current lease (all `None` while the slot
/// is free), and the last epoch used, so the next lease of the slot always has a later one. Written only by
/// `alloc` and `release`, under the table's cold mutex; the breaker's cell moves only under that mutex too.
struct SlotEntry {
    cell: ArcSwapOption<SlotCell>,
    record: ArcSwapOption<SlotRecord>,
    breaker: ArcSwapOption<breaker::PluginBreaker>,
    epoch: AtomicU32,
    /// The lease is still the image's (describe, check, open): no instance exists, so a hang of its entry is the
    /// registry's to decide when the entry returns, and the watchdog never closes it. Set by
    /// [`SlotLease::own_by_image`], cleared by [`SlotLease::adopt`] and by every new lease; read and written under
    /// the cold mutex only.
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

/// Round 14: the registry's slot table. Entries live in pages of 64, allocated under the cold mutex when the free
/// list is empty, never moved or freed; slot indices stay < 2^24 (the watch word's field).
pub struct SlotTable {
    dir: Box<[OnceLock<Mid>; FAN]>,
    /// Free slot indices and the next never-used index.
    cold: Mutex<(Vec<u32>, u32)>,
    /// Entries the watchdog found past their hard limit (each opened its instance, or found it open): what the
    /// core watch reads.
    hung: std::sync::atomic::AtomicU64,
    /// The open instances the watchdog tends (their stuck calls). Locked only while `cold` is held.
    tended: Mutex<Vec<breaker::Tended>>,
    /// Where a new lease's breaker configuration comes from ([`SlotTable::set_breaker_cfgs`]).
    breaker_cfgs: Mutex<Option<breaker::BreakerCfgs>>,
    /// Each store instance's background probe, by (slot, epoch). Locked only while `cold` is held.
    store_probers: Mutex<Vec<(u32, u32, breaker::StoreProber)>>,
    /// Per kind (`KindCode::ALL` order): the latest Unix second a cooldown of its open or probing instances ends (0 =
    /// none open), written under `cold` at every transition and release, read with one load and no lock when a
    /// refusal states its `Retry-After` ([`SlotTable::open_cooldown`]).
    open_until: [std::sync::atomic::AtomicU64; KindCode::ALL.len()],
    /// Per kind (`KindCode::ALL` order): how many of its leased instances are STOPPED, written with `open_until`, read
    /// with one load and no lock where a refusal decides it states no wait ([`SlotTable::kind_stopped`], designer
    /// 2A-sec-B K2).
    stopped: [std::sync::atomic::AtomicU32; KindCode::ALL.len()],
    /// The leased slots' scrub sets. Written only while `cold` is held.
    scrubs: ScrubInventory,
}

impl Default for SlotTable {
    fn default() -> Self {
        Self::new()
    }
}

impl SlotTable {
    /// The scrub set of the instance leasing this process slot.
    pub fn scrub_of(&self, slot: u32) -> Option<Arc<Scrub>> {
        self.record(slot).map(|record| Arc::clone(&record.scrub))
    }

    /// The scrub sets of every leased slot.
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

    /// How many entries the watchdog has found hung since start (one Relaxed load).
    pub fn hung_total(&self) -> u64 {
        self.hung.load(std::sync::atomic::Ordering::Relaxed)
    }

    fn entry(&self, slot: u32) -> Option<&SlotEntry> {
        let slot = slot as usize;
        let mid = self.dir.get(slot / (FAN * PAGE))?.get()?;
        let page = mid.get((slot / PAGE) % FAN)?.get()?;
        page.get(slot % PAGE)
    }

    /// The record of a slot that is leased now (the log sink's attribution for a running entry).
    pub(crate) fn record(&self, slot: u32) -> Option<Arc<SlotRecord>> {
        self.entry(slot)?.record.load_full()
    }

    /// Cold: under the mutex, pops a free slot, writes its record and its ceiling row (`ceilings` = the §10.6 row
    /// for this image, kind and store fact; describe's slot gets the fixed describe row, every index 5 s), gives
    /// it a later epoch and a LIVE cell, and returns the lease. Every entry (describe included: round 14 withdraws
    /// the inert slot 0) runs under a leased slot.
    pub fn alloc(self: &Arc<Self>, rec: SlotRecord, ceilings: &[u32; 64]) -> SlotLease {
        self.alloc_with(rec, ceilings, None)
    }

    /// [`Self::alloc`], the lease's breaker built from `own` when the leasing registry carries its generation's own
    /// source ([`Registry::set_breaker_cfgs`]), else from the installed one ([`Self::set_breaker_cfgs`]).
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

    /// `watch::scan`'s `ceiling` (§10.6): `ceilings_us[entry]` (Relaxed) and `epoch` (Acquire). No lock.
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

    /// `watch::scan`'s `report` (the watchdog reports a method entry at its hard limit, `watchdog::hard_limit_us`; a
    /// call that passes its soft ceiling and returns is never reported), cold: takes the mutex (so the slot cannot
    /// be released or re-allocated meanwhile). PLUGIN-FAULT-POLICY v3: a hang is not a statistic, so if the cell's
    /// epoch is still `epoch` and the instance is LIVE or PROBE its breaker is forced open (a recovery probe that
    /// hung reopens it one rung up the cooldown ladder), the state word moves to OPEN, and the move is logged
    /// `plugin_hung` with the record's (kind, configured name), entry and busy_ms, and reported as one health
    /// transition (open, cause hung). Either way the stuck call is tended: when the last stuck call of an instance a
    /// hang opened returns, the watchdog's next tick closes it at once. A released or stopped slot is left alone.
    /// Never reaches an Instance: the owner observes the state word itself. Instance owner: `is_live()` turns
    /// false, so the ports answer `CallError::Quarantined` (the kind's answer while open). Image owner: the registry
    /// checks `lease.is_live()` when the describe, migrate or open entry returns: describe → `Registry::add` refuses
    /// `Refusal { code: DescribeInvalid, field: "describe.ceiling" }`; migrate → `OpenError::Call(Quarantined)`
    /// (MIGRATION_REFUSED, nothing written); open → if INSTANCE was answered the Instance is built in that poll as
    /// always (so its Drop closes it) and dropped at once, and `open_<kind>` returns `OpenError::Call(Quarantined)`.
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
        // An image-owned slot's hang is not tended (the registry decides it when the entry returns).
        let word = (!e.image.load(Ordering::Relaxed)).then_some(holder.word);
        self.hang_locked(slot, epoch, word, &cell, &rec, &breaker);
    }

    /// The FAULT path (`driver::set_fault_sink`): the instance that holds `slot` now broke the interface contract
    /// in one call. Cold. An image-owned fault (describe, migrate, open) is only logged: there is no instance yet.
    pub(crate) fn fault(
        &self,
        slot: u32,
        image_owned: bool,
        reason: busbar_plugin_sdk::fail::FaultReason,
    ) {
        self.fault_judged(slot, image_owned, reason, false);
    }

    /// [`Self::fault`]; `refused`: a judge refused an answer the call gate let through ([`SlotTable::refused`]), the
    /// verdict on that answer (designer 2A-sec-B M1).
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
        // PLUGIN-FAULT-POLICY v3: refuse the call, not the plugin. Integrity evidence stops the instance; a
        // malformed answer or a panic counts on its breaker, and only the fault that trips it opens the instance.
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
        // rc.2 HOSTDIGEST: every digest stream the instance left open is wiped before the slot can be leased
        // again (the last entry that could run under it has returned).
        busbar_plugin_sdk::host_side::digest_streams::close_slot(slot);
        cold.0.push(slot);
        if let Some(kind) = kind {
            self.note_open_until_locked(kind);
        }
    }
}

/// One leased slot: its cell (shared with the `Instance` built over it) and record. The slot returns to the
/// table when the last entry that can log under it has returned (round 8).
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

    /// The slot's cell; `InstanceParts::cell` takes a clone of this `Arc`.
    pub fn cell(&self) -> &Arc<SlotCell> {
        &self.cell
    }

    /// Whether the slot serves: LIVE, or FAULTED (a fault streak below the trip count; PLUGIN-FAULT-POLICY v3).
    pub fn is_live(&self) -> bool {
        self.armed && self.cell.serving(self.epoch)
    }

    /// The image owns this lease until an instance is built over it ([`SlotLease::adopt`]): a hang of one of its
    /// entries is decided by the registry's check when the entry returns, never closed by the watchdog. Cold.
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

    /// The image's open hands the lease to its instance: from now on a hang is the instance's (its returning
    /// call closes it). Decided once under the table's mutex, so no hang falls between: answers whether the slot
    /// is live at the hand-over (an image-owned hang left it open, and the open is refused). Cold.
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

    /// Hands the lease to its next owner (Image chain → Instance); this one no longer releases the slot.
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

/// An opened hook: its port and the limits the instance settled at open.
type HookOpened = Result<(Arc<dyn HookPort>, InstanceLimits), OpenError>;

/// Round 34: the three plugin-answer variants carry the resolved ERROR number (`ErrorBook::resolve`; None for a
/// core-made refusal). Its `Display` writes core's own words and the code only; the plugin text is a separate
/// field, never interpolated into a message (§12.16).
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

    /// The 2a walk from secret `from` of a store, through the shared `chains::plan_order` (secret `i` of
    /// `deps` is instance `i + 1`; instance 0 is the store; core's own sections name no root).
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

    /// LIM-SLOTS_MAX: the slot table leases indices below 2^24, the watch word's field: index 16,777,215 is
    /// leased, the next lease is refused (the table is exhausted).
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

/// What `add` decodes from the kind's own describe items (validated: a bad item is `DescribeInvalid`), kept only
/// once the image is admitted.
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
                // J3: a retired describe word is the retired-word refusal (BUSBAR-7115), coded at admission.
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

/// The slot table the process-wide sinks read: the first registry's (a process has one; a second registry, which
/// only tests build, shares the sinks and is not attributed).
static ACTIVE: OnceLock<Arc<SlotTable>> = OnceLock::new();

/// A plugin instance's health state as its `plugin.health` row names it: a closed word set, one row per state
/// change of the instance's breaker (PLUGIN-FAULT-POLICY v3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HealthState {
    /// The breaker opened (a hang, consecutive faults, or a failed recovery probe): its callers are answered
    /// `Quarantined` (each kind's answer while open) until it recovers by itself.
    Open,
    /// The cooldown passed: one recovery probe may enter.
    Probing,
    /// The breaker closed: a probe succeeded or the stuck call returned.
    Closed,
    /// Integrity evidence latched the instance stopped: refused until a new lease of a verified image (a restart,
    /// or a reload that opens it again); the operator's reopen never clears it.
    Stopped,
    /// The operator reopened an open instance (the rest of its cooldown skipped).
    Reopened,
}

impl HealthState {
    /// The word the row carries in `data.state`.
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

/// Why an instance's health state changed, as its `plugin.health` row names it: a closed word set,
/// core's own words (nothing the plugin said).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HealthCause {
    /// Malformed answers or panics in a row (the FAULT path, instance-owned).
    Fault,
    /// An entry passed its watchdog hard limit.
    Hung,
    /// Integrity evidence: an answer outside its buffer, a forged or stale token.
    Integrity,
    /// The cooldown passed.
    Cooldown,
    /// A recovery probe's outcome.
    Probe,
    /// The stuck call that opened the instance returned.
    Returned,
    /// An operator's verb.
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

    /// The word the row carries in `data.cause`.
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

    /// A non-zero code for the breaker's last-cause cell.
    pub(crate) fn code(self) -> u8 {
        Self::ALL
            .iter()
            .position(|cause| *cause == self)
            .map_or(0, |at| at as u8 + 1)
    }

    /// The cause of a [`HealthCause::code`]; None for 0 (no transition yet).
    pub(crate) fn of_code(code: u8) -> Option<HealthCause> {
        Self::ALL.get(usize::from(code).checked_sub(1)?).copied()
    }
}

/// Where a plugin instance's health change is audited: `sink(kind, instance, state, cause)`, with
/// `kind` the manifest word and `instance` the configured name. The root installs it before the
/// process's plugin resources exist (it writes the `plugin.health` engine row; this crate cannot
/// name the kernel's audit).
pub type HealthSink = fn(&'static str, &str, HealthState, HealthCause);

/// The installed [`HealthSink`]. A second installation is ignored; before installation a
/// transition is only logged. Called on the FAULT and watchdog paths only (once per state change,
/// never on a healthy call); the sink queues the row in memory and makes no store call.
static HEALTH_SINK: OnceLock<HealthSink> = OnceLock::new();

/// Install the process's plugin health sink: where a state change of a live plugin instance is
/// audited. A second call is ignored.
pub fn set_health_sink(sink: HealthSink) {
    let _ = HEALTH_SINK.set(sink);
}

/// OWNER (rc.2, the one generic load step: settings > validate > load or fail): where a plugin's refusal to load
/// is logged and audited: `sink(kind, instance, code, reason)`, with `kind` the manifest word, `instance` the
/// configured name, `code` the plugin's FAIL code and `reason` the plugin's own text, scrubbed and cut as every
/// plugin text (`scrub::fail_text`). The root installs it (it writes the log line and the engine audit row as
/// [`declined_message`]); this crate cannot name the kernel's audit.
pub type DeclineSink = fn(&'static str, &str, u32, &str);

/// The installed [`DeclineSink`]. A second installation is ignored. Called once per declined load (cold).
static DECLINE_SINK: OnceLock<DeclineSink> = OnceLock::new();

/// Install the process's decline sink: where a plugin that declined to load is logged and audited. A second call
/// is ignored.
pub fn set_decline_sink(sink: DeclineSink) {
    let _ = DECLINE_SINK.set(sink);
}

/// The words a declined load is logged and audited with: `plugin declined to load: <the plugin's reason>`.
#[must_use]
pub fn declined_message(reason: &str) -> String {
    format!("plugin declined to load: {reason}")
}

/// A refusal of the generic load step as the open's error: when the plugin itself refused (its FAIL at `check` or
/// `open`, `OpenError::Config` / `OpenError::Failed` built from its answer), the decline is reported once to the
/// installed sink with the plugin's code and reason. The error is returned unchanged: the instance is not loaded.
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

/// The call gate's report of a recovery probe it let in (`call::Probe`, holding the probe generation `won` it won),
/// settled on the process's slot table. Cold: only a call that won a probe reaches it.
pub(crate) fn settle_probe(slot: u32, epoch: u32, won: u64, probed: Probed) {
    if let Some(table) = ACTIVE.get() {
        table.settle_probe_won(slot, epoch, won, probed);
    }
}

/// The probe generation a call that just won the recovery probe of the instance leasing `slot` holds
/// ([`SlotTable::probe_won`], designer 2A-sec-B M3). Cold: only a call that won a probe reaches it.
pub(crate) fn probe_won(slot: u32) -> u64 {
    ACTIVE.get().map_or(0, |table| table.probe_won(slot))
}

/// The call gate's report that a call it let through on its cold side (a FAULTED instance's call, `streak`, or the
/// recovery probe) returned an answer, before that answer's judge has decided ([`SlotTable::answered`]). Cold: only
/// a call that took the gate's cold side reaches it.
pub(crate) fn answered(slot: u32, epoch: u32, streak: bool) {
    if let Some(table) = ACTIVE.get() {
        table.answered(slot, epoch, streak);
    }
}

/// The process's instance breakers as the operator view reads them (`/metrics`, the stats view): every leased
/// instance whose breaker has moved at least once since its lease began (an instance that never faulted has no
/// series). Cold: read at scrape time.
pub fn breaker_views() -> Vec<BreakerView> {
    ACTIVE.get().map_or_else(Vec::new, |table| {
        table
            .breakers()
            .into_iter()
            .filter(|view| view.since != 0 || view.state != "closed")
            .collect()
    })
}

/// PLUGIN-FAULT-POLICY v3 N10 (designer 2A B3): the operator's reopen of an OPEN instance of this process, by kind
/// word and configured name ([`SlotTable::reopen_named`]); a stopped instance is refused. None before the process's
/// plugin resources exist. The admin verb calls it; a restart opens every instance fresh.
pub fn reopen_instance(kind: &str, name: &str) -> Option<Result<Reopen, UnknownKind>> {
    Some(ACTIVE.get()?.reopen_named(kind, name))
}

/// Test support (PLUGIN-FAULT-POLICY v3 N10): lease a synthetic instance `(kind, name)` on the process's slot table and
/// move it through the real fault path: OPEN (three malformed answers in a row) or, with `stopped`, STOPPED
/// (integrity evidence). None before the process's plugin resources exist. The lease releases the slot when dropped.
#[cfg(any(test, feature = "test-support"))]
pub fn faulted_instance_for_test(kind: KindCode, name: &str, stopped: bool) -> Option<SlotLease> {
    use busbar_plugin_sdk::fail::FaultReason;
    let table = ACTIVE.get()?;
    let lease = table.alloc(
        SlotRecord {
            kind,
            name: Arc::from(name),
            scrub: Arc::new(Scrub::new()),
            errors: &ErrorBook::None,
            undeclared_warned: AtomicBool::new(false),
        },
        &[50_000; 64],
    );
    if stopped {
        table.fault(lease.slot(), false, FaultReason::BadToken);
    } else {
        for _ in 0..3 {
            table.fault(lease.slot(), false, FaultReason::MissingFail);
        }
    }
    Some(lease)
}

/// The process's open instances of `kind`: their remaining cooldown ([`SlotTable::open_cooldown`]). The root
/// installs it as the auth door's `Retry-After` source. Cold.
pub fn open_cooldown_remaining(kind: KindCode) -> Option<u64> {
    ACTIVE.get()?.open_cooldown(kind, unix_now())
}

/// Whether an instance of `kind` of this process is STOPPED ([`SlotTable::kind_stopped`], designer 2A-sec-B K2): the
/// root installs it as the admin door's reading of a stopped auth provider. Cold: read only where a refusal is built.
pub fn kind_stopped(kind: KindCode) -> bool {
    ACTIVE.get().is_some_and(|table| table.kind_stopped(kind))
}

/// The core flusher's tick (`advanced.usage_flush_interval_ms`): start the background `clock` probe of every
/// open store instance whose cooldown has passed, each as its own task on the current runtime, so the flusher
/// never waits on a store that may not answer (the probe call's own deadline bounds it). A store is never
/// probed by a request. Nothing due, or no runtime: returns at once.
pub fn probe_open_stores() {
    let (Some(table), Ok(runtime)) = (ACTIVE.get(), tokio::runtime::Handle::try_current()) else {
        return;
    };
    for (slot, epoch, prober) in table.store_probes_due(unix_now()) {
        let table = Arc::clone(table);
        drop(runtime.spawn(async move {
            let probed = prober().await;
            table.settle_probe(slot, epoch, probed);
        }));
    }
}

fn report_health(kind: KindCode, instance: &str, state: HealthState, cause: HealthCause) {
    if let Some(sink) = HEALTH_SINK.get() {
        sink(kind.word(), instance, state, cause);
    }
}

/// Once per process: the watch table, the entry fault sink (`driver::set_fault_sink`: quarantine the slot's
/// instance when the entry was an instance's, audit either way) and the log sink (`host_vt::set_log_sink`: every
/// plugin line attributed by the entry's slot and scrubbed with that slot's set, I14).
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

/// The proxy of a kind refused an instance of another kind: a registry bug, never a plugin's.
fn not_this_kind() -> OpenError {
    OpenError::Call(CallError::Fault(
        busbar_plugin_sdk::fail::FaultReason::BadInstance,
    ))
}

/// The metrics an opened instance's METRIC observations go to (IF §12.17, DES-NATIVE-HOOKS-PARITY §B.2(5)): the
/// process recorder core made, asked with the instance's admitted D_METRIC declarations under its configured
/// name. `None` when core made no recorder. A hook consults this sink only on an answer with metrics. A recorder that refuses declarations admission accepted fails the open.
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

/// Every `{"$secret": n}` handle in a bound config.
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

/// C-NEED-DECODE `bad_endpoint_records_are_invalid` (TRANSPORT-SECURITY-POLICY §8 test 10, IF §3 round 32; moved
/// here from busbar-plugin-test `c_need_decode`, whose case index points at this module): a CHECK answer's
/// ENDPOINT records decode in answer order; more than 16, a dest over 2,048 bytes or not UTF-8, an op other than
/// OPEN/FETCH, an egress class above LOOPBACK_ALLOWED, the retired bit 0x200 or any other stray bit is INVALID,
/// which refuses CONFIG naming the instance.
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

    /// The CONFIG refusal's text for `endpoints`; anything else fails the test.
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

        // Sixteen is the bound; the seventeenth is INVALID.
        let sixteen = [(op::OPEN, db, &b"h:1"[..]); 16];
        assert_eq!(
            decode_endpoints(answer(&sixteen).as_bytes(), NAME)
                .expect("sixteen endpoints decode")
                .len(),
            16
        );
        let seventeen = [(op::OPEN, db, &b"h:1"[..]); 17];
        assert!(invalid(&seventeen).contains("more than 16"));

        // 2,048 dest bytes is the bound; one more is INVALID, and so is a dest that is not UTF-8.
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

        // An op other than OPEN or FETCH.
        for unknown in [0, 2, 0xFF, u32::MAX] {
            assert!(
                invalid(&[(unknown, db, &b"h:1"[..])]).contains("(op)"),
                "op {unknown}"
            );
        }

        // An egress class above LOOPBACK_ALLOWED, the retired 0x200 and any other stray bit.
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

/// Native metadata readers for the composition root (LIFECYCLE-A-PLAN WP1).
mod facts;
/// The recognizer's plane instance names and the `--stdio` judgement (WP1-GAP r3).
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

/// OPERATOR-INFRASTRUCTURE R1: private-reach CHECK endpoints against the values the operator wrote at the image's
/// declared `fetch` endpoint positions (INTERFACE-MOVE row 17), its audit sink and the `--validate` notes.
pub mod operator_hosts;

#[cfg(test)]
mod operator_hosts_tests;

#[cfg(test)]
mod operator_hosts_ref_tests;

#[cfg(test)]
mod image_hang_tests;

#[cfg(test)]
mod streak_tests;

/// INTERFACE-MOVE row 26: the authorization endpoint an auth plugin states at open, judged and pinned as the
/// generation's browser-login origin; its `--validate` notes and the per-generation change the root audits.
pub mod authorization;

#[cfg(test)]
mod authorization_tests;

#[cfg(test)]
mod declined_tests;

/// The one describe sequence (DES-443 r3 §3.3), for an admitted image (`ImagesBuilder::admit`) and an opened one
/// under inspection alike: a slot leased on the describe row, the crossing `cross` inside `entry::guard`, the
/// ceiling liveness check, the answer parse and `decode_described` (D_SCHEMA held to core's validator) and the
/// kind items. `cross` is the only difference: `Admitted::describe` or `Opened::describe`.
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
    // The describe entry is the image's: its hang is `describe.ceiling`, never closed by the watchdog.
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

/// The checks `admit_described` applies after describe that read only the decoded describe, for an inspection
/// (DES-443 r3 §3.3): the §10.6 ceiling row. NameConflict is not an inspection's concern (no configuration is admitted).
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
    /// SDK rc.2: the instance's ledger door, made at open from its describe (its D_LEDGER things) over this
    /// registry's ledger channel ([`Self::with_ledger`]); `None` when the image declared none, so a LEDGER row
    /// it states is a FAULT (an undeclared thing).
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
