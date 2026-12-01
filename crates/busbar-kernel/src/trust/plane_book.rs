// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The trust book as the plane sees it: SIGHT, TRUST_SERVES, TRUST_STATE, TGT_SIGHT, TRUST_VERIFY and the operator's
//! approve/revoke/release (IF §12.14). The frozen contract is the public methods of
//! [`CoreTrustBook`] (W1-K10's implementation), the kernel judge (`trust::book`) over durable rows, with today's `trust.verify` body for
//! TRUST_VERIFY and [`approval_entry`] reading one `trust.<plane instance>.<upstream>` approval.

use std::sync::Arc;

use busbar_contract::json::{self, JsonContainerTrait as _, JsonValueTrait as _, Value};
use busbar_plugin_sdk::host_side::caller::{BoxFut, Caller};
use busbar_plugin_sdk::plane::{
    DISTRUST_CHANGED, DISTRUST_NONE, DISTRUST_NOT_APPROVED, DISTRUST_QUARANTINED, DISTRUST_UNKNOWN,
    DISTRUST_UNKNOWN_ITEM, DISTRUST_UNSIGHTED, SIGNED_MALFORMED_ROOT, SIGNED_MALFORMED_SIGNATURE,
    SIGNED_VERIFIED,
};
use busbar_ports::plane::TrustItem;

use super::book::{self as kernel_book, Distrust, Effect, Reviewed, Ruling, RulingRow, TrustFacts};
use super::demotion::DemotionRecord;
use super::section::{DeclaredPin, TrustEntry};
use crate::host_services::demotion_key;
use crate::plugin_records::RecordsDenied;

/// Audit action: a sighting moved from its approval (the counterparty's catalogue or one item); the detail names
/// the item, empty for the catalogue.
pub const AUDIT_TRUST_DRIFT: &str = "trust_drift";
/// Audit action: a TRUST_VERIFY verdict; the detail is the `SIGNED_*` number.
pub const AUDIT_TRUST_VERIFY: &str = "trust_verify";
/// Audit action: a TRUST_VERIFY with no authenticity root configured for the counterparty.
pub const AUDIT_TRUST_ROOT_MISSING: &str = "trust_root_missing";
/// `named` is at most this many bytes (IF §12.14).
pub(crate) const MAX_NAMED: usize = 128;
/// The approval digests' text form: `sha256:` and 64 lowercase hex digits (IF §12.10 TRUST_APPROVAL).
pub(crate) const DIGEST_PREFIX: &str = "sha256:";

/// Where the book's trust actions are audited: one `busbar::audit` event per action. Core text only:
/// names and verdict numbers, never a payload. One concrete sink (arch lints section 3.1: a trait needs two
/// production implementations); the kernel's own tests also read the actions back.
#[derive(Default)]
pub struct TrustAudit {
    #[cfg(test)]
    recorded: Option<std::sync::Mutex<Vec<&'static str>>>,
}

impl TrustAudit {
    /// The audit sink: every action is a `busbar::audit` event.
    #[must_use]
    pub fn tracing() -> Self {
        Self::default()
    }

    /// Audit one trust action.
    pub fn record(&self, action: &'static str, plane: &str, party: &str, detail: &str) {
        tracing::info!(target: "busbar::audit", action, plane, party, detail, "trust");
        #[cfg(test)]
        if let Some(recorded) = &self.recorded {
            recorded
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(action);
        }
    }

    /// A sink that also keeps the actions it audited, for the kernel's tests.
    #[cfg(test)]
    pub(crate) fn recording() -> Self {
        Self {
            recorded: Some(std::sync::Mutex::default()),
        }
    }

    /// The actions audited so far (a recording sink only).
    #[cfg(test)]
    pub(crate) fn actions(&self) -> Vec<String> {
        self.recorded.as_ref().map_or_else(Vec::new, |recorded| {
            recorded
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .iter()
                .map(|action| (*action).to_owned())
                .collect()
        })
    }
}

/// `sha256:<hex>` of a digest.
#[must_use]
pub fn digest_text(digest: &[u8; 32]) -> String {
    format!("{DIGEST_PREFIX}{}", hex::encode(digest))
}

/// The digest of a `sha256:<hex>` text, `None` for any other text.
#[must_use]
pub fn digest_of(text: &str) -> Option<[u8; 32]> {
    let hex_part = text.strip_prefix(DIGEST_PREFIX)?;
    let mut out = [0u8; 32];
    hex::decode_to_slice(hex_part, &mut out).ok()?;
    Some(out)
}

fn distrust_code(why: Distrust) -> u32 {
    match why {
        Distrust::Unknown => DISTRUST_UNKNOWN,
        Distrust::Unsighted => DISTRUST_UNSIGHTED,
        Distrust::Quarantined => DISTRUST_QUARANTINED,
        Distrust::NotApproved => DISTRUST_NOT_APPROVED,
        Distrust::Changed => DISTRUST_CHANGED,
        Distrust::UnknownItem => DISTRUST_UNKNOWN_ITEM,
    }
}

/// One `trust.<plane instance>.<upstream>` value (IF §12.10 CORE_CFG(TRUST_APPROVAL), §12.14): `root` =
/// `{mechanism, key}` (the registration pin: the authenticity root `verify` checks signatures with; the
/// mechanism word is the plane's),
/// `fingerprint` = the catalogue hash the operator approved, `items` = item name → its approved `sha256:` digest.
/// Every key is optional; any other key, or a digest in another form, is refused with core's text.
pub fn approval_entry(at: &str, value: &Value) -> Result<TrustEntry, String> {
    let map = value
        .as_object()
        .ok_or_else(|| format!("`{at}` must be a mapping"))?;
    for (key, _) in map {
        if !matches!(key, "root" | "fingerprint" | "items") {
            return Err(format!(
                "`{at}.{key}` is not a trust approval key; the keys are root, fingerprint, items"
            ));
        }
    }
    let text = |v: Option<&Value>, name: &str| -> Result<Option<String>, String> {
        match v {
            None => Ok(None),
            Some(v) if v.is_null() => Ok(None),
            Some(v) => match v.as_str() {
                Some(s) if s.trim().is_empty() => Ok(None),
                Some(s) => Ok(Some(s.to_owned())),
                None => Err(format!("`{at}.{name}` must be text")),
            },
        }
    };
    let fingerprint = text(map.get(&"fingerprint"), "fingerprint")?;
    let pin = match map.get(&"root") {
        None => fingerprint.clone().map(fingerprint_pin),
        Some(v) if v.is_null() => fingerprint.clone().map(fingerprint_pin),
        Some(v) => {
            let root = v
                .as_object()
                .ok_or_else(|| format!("`{at}.root` must be a mapping"))?;
            let mechanism = text(root.get(&"mechanism"), "root.mechanism")?
                .ok_or_else(|| format!("`{at}.root.mechanism` is required"))?;
            let key = text(root.get(&"key"), "root.key")?
                .ok_or_else(|| format!("`{at}.root.key` is required"))?;
            // The one decoder TRUST_VERIFY uses, run where the approval loads (DES-QE-PLANE-ROOT r2).
            super::signed::root_key(&key).map_err(|_| {
                format!(
                    "`{at}.root.key` is not an Ed25519 public key (RFC 8410 SubjectPublicKeyInfo, \
                     standard base64), which `root.mechanism: {mechanism}` verifies signatures with"
                )
            })?;
            Some(DeclaredPin {
                mechanism,
                root: true,
                peer_key: false,
                key: Some(key),
                fingerprint: fingerprint.clone(),
            })
        }
    };
    let mut approved = std::collections::BTreeMap::new();
    match map.get(&"items") {
        None => {}
        Some(v) if v.is_null() => {}
        Some(v) => {
            let items = v
                .as_object()
                .ok_or_else(|| format!("`{at}.items` must be a mapping"))?;
            for (item, digest) in items {
                let digest = text(Some(digest), &format!("items.{item}"))?;
                let Some(digest) = digest else {
                    continue;
                };
                if digest_of(&digest).is_none() {
                    return Err(format!(
                        "`{at}.items.{item}` must be `sha256:` and 64 hex digits"
                    ));
                }
                approved.insert(item.to_owned(), digest.to_ascii_lowercase());
            }
        }
    }
    Ok(TrustEntry {
        pin,
        policy: super::reverify::Policy {
            ttl_ms: 0,
            recovery_backoff_ms: 0,
        },
        approved,
    })
}

/// The pin of an approval that names only a catalogue fingerprint.
fn fingerprint_pin(fingerprint: String) -> DeclaredPin {
    DeclaredPin {
        mechanism: "fingerprint".to_owned(),
        root: false,
        peer_key: false,
        key: None,
        fingerprint: Some(fingerprint),
    }
}

/// A plane instance's configured upstreams as its counterparties when no `trust.<plane instance>.<upstream>` value
/// is configured for them: nothing pinned, nothing approved. Every native trust check on such a counterparty
/// refuses until the operator approves what the plane sighted (or a kept decision replays at admission).
#[must_use]
pub fn unapproved<'a>(upstreams: impl IntoIterator<Item = &'a str>) -> Vec<(String, TrustEntry)> {
    upstreams
        .into_iter()
        .map(|name| {
            (
                name.to_owned(),
                TrustEntry {
                    pin: None,
                    policy: super::reverify::Policy {
                        ttl_ms: 0,
                        recovery_backoff_ms: 0,
                    },
                    approved: std::collections::BTreeMap::new(),
                },
            )
        })
        .collect()
}

/// The trust book planes run on (IF §12.14): the kernel's judge ([`kernel_book::TrustBook`], the serving
/// kernel's own, so the core admin trust API lists and decides the same keys) over core's durable trust record
/// ([`DemotionRecord`]: the host-private `trust` rows of the core Store the admin trust verbs keep their rulings
/// in), keyed by the plane instance name and the configured upstream name, so every replica and every restart
/// reads the same rulings, whichever path made them.
pub struct CoreTrustBook {
    book: Arc<kernel_book::TrustBook>,
    record: Arc<DemotionRecord>,
    audit: Arc<TrustAudit>,
    clock_ms: fn() -> u64,
}

/// A durable write the record did not definitely apply: the book refuses (fail closed). An unknown outcome is
/// refused too; its attempt stays retained in the record and may still land.
fn unkept<E>(_: E) -> RecordsDenied {
    RecordsDenied::Unavailable
}

impl CoreTrustBook {
    /// A book over the kernel judge `book`, keeping its rows in `record`, auditing to `audit`, timed by
    /// `clock_ms` (UNIX milliseconds).
    pub fn new(
        book: Arc<kernel_book::TrustBook>,
        record: Arc<DemotionRecord>,
        audit: Arc<TrustAudit>,
        clock_ms: fn() -> u64,
    ) -> Self {
        Self {
            book,
            record,
            audit,
            clock_ms,
        }
    }

    /// The kernel judge this book runs on.
    #[must_use]
    pub fn judge(&self) -> &Arc<kernel_book::TrustBook> {
        &self.book
    }

    /// Admits plane instance `plane_name` with its approvals at once: [`Self::stage`], then
    /// [`StagedAdmission::commit`]. A generation that may still be refused stages instead, so the live book
    /// takes its approvals only when it is published.
    pub async fn admit(
        &self,
        plane_name: &str,
        entries: Vec<(String, TrustEntry)>,
    ) -> Result<(), RecordsDenied> {
        self.stage(plane_name, entries).await?.commit();
        Ok(())
    }

    /// Reads what plane instance `plane_name` is admitted with (its approvals, one per configured upstream, from
    /// [`approval_entry`] or [`unapproved`], and the rulings and quarantines the durable record holds for it)
    /// WITHOUT touching the live book: nothing changes until [`StagedAdmission::commit`], so a generation refused
    /// at any point before its publication leaves the book exactly as it was (TRUST-RELOAD-STAGE). A reload
    /// admits again; a counterparty whose declaration did not change keeps its state. A counterparty decided after
    /// this read began, up to the commit, keeps that decision, never an older row read before it (a revoke made
    /// while a reload is prepared is never undone by it). A record with no Store attached keeps nothing, so it
    /// stages nothing (fail closed: every check stays unknown).
    pub async fn stage(
        &self,
        plane_name: &str,
        entries: Vec<(String, TrustEntry)>,
    ) -> Result<StagedAdmission, RecordsDenied> {
        if !self.record.bound() {
            return Err(RecordsDenied::Unavailable);
        }
        let read_at = self.book.ruling_snapshot();
        let kept = self.record.snapshot().await.map_err(unkept)?;
        let prefix = demotion_key(plane_name, "");
        let demoted = kept
            .demotions
            .iter()
            .filter_map(|row| {
                let party = row.upstream.strip_prefix(prefix.as_str())?;
                Some((party.to_owned(), row.recorded_at.saturating_mul(1_000)))
            })
            .collect();
        Ok(StagedAdmission {
            book: Arc::clone(&self.book),
            instance: Arc::from(plane_name),
            entries,
            demoted,
            rulings: kept.rulings,
            read_at,
        })
    }

    /// Keep one ruling, clearing the quarantine rows it supersedes in the same commit.
    async fn keep_decision(&self, row: &RulingRow, clear: &[String]) -> Result<(), RecordsDenied> {
        self.record
            .keep_decision_attempt(row, clear)
            .await
            .map_err(unkept)
    }

    /// Keep (`Some`, at that UNIX millisecond) or clear (`None`) the counterparty's quarantine.
    async fn keep_quarantine(
        &self,
        plane_name: &str,
        party: &str,
        at_ms: Option<u64>,
    ) -> Result<(), RecordsDenied> {
        let key = demotion_key(plane_name, party);
        match at_ms {
            Some(at) => self
                .record
                .record(&key, super::TrustState::Quarantined.word(), at / 1_000)
                .await
                .map_err(unkept),
            None => self.record.clear(&key).await.map_err(unkept),
        }
    }

    /// One operator decision: rule it under the book's permit, keep it durably (with the quarantine rows it
    /// supersedes, `clear`), then apply it.
    async fn decide(
        &self,
        plane_name: &str,
        party: &str,
        item: Option<&str>,
        ruling: Ruling,
        reviewed: Option<Reviewed<'_>>,
    ) -> Result<(), RecordsDenied> {
        let permit = self
            .book
            .begin_decision(plane_name, party, item)
            .map_err(|_| RecordsDenied::Invalid)?;
        let fact = self
            .book
            .rule(plane_name, party, item, ruling, reviewed)
            .map_err(|_| RecordsDenied::Invalid)?;
        let clear = if item.is_none() && ruling == Ruling::Approve {
            vec![demotion_key(plane_name, party)]
        } else {
            Vec::new()
        };
        self.keep_decision(&fact, &clear).await?;
        permit.apply(&fact).map_err(|_| RecordsDenied::Invalid)?;
        Ok(())
    }

    fn judged(
        &self,
        plane_name: &str,
        party: &str,
        item: Option<&str>,
        digest: Option<&str>,
    ) -> u32 {
        let facts = TrustFacts {
            counterparty: party,
            item,
            digest,
        };
        match self.book.judge(plane_name, &facts) {
            Ok(()) => DISTRUST_NONE,
            Err(why) => distrust_code(why),
        }
    }
}

/// One plane instance's trust admission, read ([`CoreTrustBook::stage`]) but not yet in the live book.
/// Dropped uncommitted, it changes nothing.
pub struct StagedAdmission {
    book: Arc<kernel_book::TrustBook>,
    instance: Arc<str>,
    entries: Vec<(String, TrustEntry)>,
    /// The record's quarantines of this instance: (counterparty, UNIX milliseconds).
    demoted: Vec<(String, u64)>,
    rulings: Vec<RulingRow>,
    /// The book's decision epochs taken before the record was read: a counterparty decided since replays none
    /// of the rows read.
    read_at: kernel_book::RulingSnapshot,
}

impl StagedAdmission {
    /// Put the admission in the live book, judged against the book as it is now: a counterparty decided since
    /// the read began keeps its live decision.
    pub fn commit(self) {
        self.book.admit_read_since(
            &self.instance,
            self.entries,
            self.demoted.iter().map(|(party, at)| (party.as_str(), *at)),
            &self.rulings,
            Some(&self.read_at),
        );
    }
}

/// A generation's staged trust admissions (TRUST-RELOAD-STAGE): every plane instance's
/// [`StagedAdmission`], committed together, once, when the generation is published. A generation refused
/// before then drops them, and the trust book (shared by every generation, A2T-RELOAD) is left as it was.
#[derive(Default)]
pub struct StagedTrust {
    staged: std::sync::Mutex<Vec<StagedAdmission>>,
}

impl StagedTrust {
    /// Hold `admission` until [`Self::commit`].
    pub fn stage(&self, admission: StagedAdmission) {
        self.staged
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(admission);
    }

    /// Commit every held admission, in the order staged. Each is committed once: a second call commits nothing.
    pub fn commit(&self) {
        let staged = std::mem::take(
            &mut *self
                .staged
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        for admission in staged {
            admission.commit();
        }
    }
}

/// Keyed by (plane instance name, configured upstream name): durable, replica-shared.
impl CoreTrustBook {
    /// SIGHT: record the observation (catalogue hash stamps the re-verification clock; each item digest is
    /// compared with the approval; drift quarantines the counterparty and is audited `trust_drift`).
    pub fn sight<'a>(
        &'a self,
        plane: &'a Caller<'_>,
        party: &'a str,
        catalog: Option<[u8; 32]>,
        items: &'a [(&'a str, [u8; 32])],
    ) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(async move {
            let label = plane.name;
            if let Some(catalog) = catalog {
                // The sighting's one reading of the clock: its judgement and its quarantine row's.
                let now_ms = (self.clock_ms)();
                let _permit = self
                    .book
                    .begin_sighting(label, party, None)
                    .map_err(|_| RecordsDenied::Invalid)?;
                let (_, effect) = self
                    .book
                    .sight(label, party, &digest_text(&catalog), now_ms)
                    .map_err(|_| RecordsDenied::Invalid)?;
                match effect {
                    Effect::Demote => {
                        self.audit.record(AUDIT_TRUST_DRIFT, label, party, "");
                        self.keep_quarantine(label, party, Some(now_ms)).await?;
                    }
                    Effect::Clear => self.keep_quarantine(label, party, None).await?,
                    Effect::None => {}
                }
            }
            for (item, digest) in items {
                let mut permit = self
                    .book
                    .begin_sighting(label, party, Some(*item))
                    .map_err(|_| RecordsDenied::Invalid)?;
                let (_, demotion) = self
                    .book
                    .sight_item_kept(label, party, item, &digest_text(digest))
                    .map_err(|_| RecordsDenied::Invalid)?;
                if let Some(fact) = demotion {
                    permit.demoted();
                    self.audit.record(AUDIT_TRUST_DRIFT, label, party, item);
                    self.keep_decision(&fact, &[]).await?;
                }
            }
            Ok(())
        })
    }

    /// TRUST_SERVES: DISTRUST_NONE or the DISTRUST_* that refuses (digest None = the last sighting). Never pends.
    pub fn serves(
        &self,
        plane: &Caller<'_>,
        party: &str,
        item: Option<(&str, Option<[u8; 32]>)>,
    ) -> u32 {
        let digest = item.and_then(|(_, d)| d).map(|d| digest_text(&d));
        self.judged(
            plane.name,
            party,
            item.map(|(name, _)| name),
            digest.as_deref(),
        )
    }

    /// TRUST_STATE: the counterparty verdict and per-item state, for the plane's admin views.
    pub fn state(
        &self,
        plane: &Caller<'_>,
        party: &str,
        sink: &mut dyn FnMut(TrustItem<'_>),
    ) -> (u32, Option<[u8; 32]>) {
        let verdict = self.judged(plane.name, party, None, None);
        if verdict == DISTRUST_UNKNOWN {
            return (verdict, None);
        }
        // One snapshot of the rows: the catalogue digest and every item state come from the same read.
        let mut catalog = None;
        for row in self.book.rows() {
            if row.instance != plane.name || row.counterparty != party {
                continue;
            }
            let Some(item) = row.item.as_deref() else {
                catalog = row.seen.as_deref().and_then(digest_of);
                continue;
            };
            sink(TrustItem {
                name: item,
                verdict: self.judged(plane.name, party, Some(item), None),
                approved: row.approved.as_deref().and_then(digest_of),
                sighted: row.seen.as_deref().and_then(digest_of),
            });
        }
        (verdict, catalog)
    }

    /// Upstreams of this plane instance whose re-verification is due; K8 runs `probe(TGT_SIGHT)` for each
    /// (and on DX_RESIGHT), with RetrySite::PlaneProbe.
    pub fn due(&self, plane: &Caller<'_>, now_s: u64) -> Vec<Box<str>> {
        self.book
            .due_at(plane.name, now_s.saturating_mul(1_000))
            .unwrap_or_default()
            .into_iter()
            .map(String::into_boxed_str)
            .collect()
    }

    /// Whether the one upstream `party` of this plane instance is due re-verification now: [`Self::due`] for one
    /// member, read without listing the others (the probe service asks it per member on its tick).
    #[must_use]
    pub fn due_member(&self, plane: &Caller<'_>, party: &str) -> bool {
        self.book.due_one(plane.name, party, (self.clock_ms)())
    }

    /// Round 7. TRUST_VERIFY: verify `signatures` (JSON array of `{protected, signature}`; empty = none) over
    /// `payload` with the authenticity root configured for (`plane.name`, `party`) in TRUST_APPROVAL. The root's
    /// key selects the algorithm (through `busbar-crypto`'s JWS verify, I12); a header naming another algorithm
    /// is SIGNED_ALGORITHM, an unknown `crit` member SIGNED_CRITICAL (both write the name into `named`, ≤ 128
    /// bytes). No root configured => SIGNED_MALFORMED_ROOT, audited `trust_root_missing`. Returns SIGNED_*
    /// (§8.6). Never pends, never allocates beyond `named`; audited `trust_verify` with the verdict. Today's
    /// kernel `trust.verify` body moves here unchanged.
    pub fn verify(
        &self,
        plane: &Caller<'_>,
        party: &str,
        payload: &[u8],
        signatures: &[u8],
        named: &mut String,
    ) -> u32 {
        let verdict = match self.book.root_key(plane.name, party) {
            Ok(Some(key)) => verified(&key, payload, signatures, named),
            Ok(None) | Err(_) => {
                self.audit
                    .record(AUDIT_TRUST_ROOT_MISSING, plane.name, party, "");
                SIGNED_MALFORMED_ROOT
            }
        };
        self.audit
            .record(AUDIT_TRUST_VERIFY, plane.name, party, &verdict.to_string());
        verdict
    }

    /// Operator actions (core admin API only, never ABI, never a plane verb; round 7): approve an item digest
    /// or the counterparty, revoke an approval, clear a quarantine.
    pub fn approve<'a>(
        &'a self,
        plane_name: &'a str,
        party: &'a str,
        item: &'a str,
        digest: [u8; 32],
    ) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(async move {
            let item = (!item.is_empty()).then_some(item);
            let reviewed = digest_text(&digest);
            self.decide(
                plane_name,
                party,
                item,
                Ruling::Approve,
                Some(Reviewed::Seen(&reviewed)),
            )
            .await
        })
    }

    pub fn revoke<'a>(
        &'a self,
        plane_name: &'a str,
        party: &'a str,
        item: &'a str,
    ) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(async move {
            let item = (!item.is_empty()).then_some(item);
            self.decide(plane_name, party, item, Ruling::Revoke, None)
                .await
        })
    }

    pub fn release<'a>(
        &'a self,
        plane_name: &'a str,
        party: &'a str,
    ) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(async move {
            self.decide(plane_name, party, None, Ruling::Approve, None)
                .await
        })
    }
}

/// The `trust.verify` body (formerly host_services `trust_verify`), as a TRUST_VERIFY verdict: `signatures` (empty =
/// none) over `payload` under the root `key`. A signatures document that is not JSON is
/// SIGNED_MALFORMED_SIGNATURE (today's service refused it outright; an intent answers a verdict).
fn verified(key: &str, payload: &[u8], signatures: &[u8], named: &mut String) -> u32 {
    let sigs = match signatures {
        [] => Value::new(),
        doc => match json::parse_value(doc) {
            Ok(v) => v,
            Err(_) => return SIGNED_MALFORMED_SIGNATURE,
        },
    };
    match super::signed::root_key(key).and_then(|root| super::signed::verify(payload, &sigs, &root))
    {
        Ok(()) => SIGNED_VERIFIED,
        Err((verdict, name)) => {
            let mut end = name.len().min(MAX_NAMED);
            while !name.is_char_boundary(end) {
                end -= 1;
            }
            named.push_str(&name[..end]);
            u32::try_from(verdict).unwrap_or(SIGNED_MALFORMED_SIGNATURE)
        }
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/plane_book_tests.rs"]
mod plane_book_tests;
