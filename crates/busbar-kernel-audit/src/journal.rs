// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Linked records use `audit.link_line.v1`, or `audit.billing_line.v1` for complete selected
//! billing evidence. FORMATS2 (designer 1A-switch (a), FORMATS-PUBLISHED-NAMES): both tags are names
//! no build wrote before; development builds journalled the same lines as `audit.v8` and
//! `audit.v9`, and their stores are refused at boot.
//! Legacy records keep their original recipes and bytes.

use busbar_contract::caps::UnitKey;

use crate::record::{
    direction_tag, finish_tag, step_tag, AuditRecord, OutcomeTag, QuantitySource, SubjectValue,
};

// The read-back half (a journalled body decoded at restore or by an admin read) runs off the
// request path.
pub use crate::off_path::journal::{from_journal_body, head_from_journal_body, JournalHead};

/// The tag for keyed audit records with legacy whole-count framing.
pub const JOURNAL_TAG: &str = "audit.v5";

/// Journal encoding for explicitly versioned exact decimal quantities.
pub(crate) const JOURNAL_TAG_V6: &str = "audit.v6";

/// Journal encoding for recipe `v7`: the `v6` body plus the unit facts after it.
pub(crate) const JOURNAL_TAG_V7: &str = "audit.v7";

/// Journal encoding for the link-only line ([`crate::recipe::Recipe::V8`], SEALING-FIX §3.1): the
/// `v7` content behind a fixed header of raw fingerprints and `linked_ms`, with no signature.
pub(crate) const JOURNAL_TAG_V8: &str = "audit.link_line.v1";

/// Complete selected billing linked content ([`crate::recipe::Recipe::V9`]).
pub(crate) const JOURNAL_TAG_V9: &str = "audit.billing_line.v1";

/// The original journal format retained for legacy digest recipes.
pub(crate) const JOURNAL_TAG_V4: &str = "audit.v4";

/// The record failed billing validation or exceeded a field or whole-body encoding limit.
///
/// The body is REFUSED whole rather than cut: a field cut to fit — possibly inside a UTF-8
/// sequence — makes a journalled record that either fails to decode at boot or decodes to a record
/// that no longer hashes to its own digest, and nothing would have said so when it was written.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FieldTooLong;

impl std::fmt::Display for FieldTooLong {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("journal encoding refused the record: invalid billing data or a field or body size limit exceeded")
    }
}

impl std::error::Error for FieldTooLong {}

/// The journal body of one sealed record.
pub fn journal_body(record: &AuditRecord) -> Result<Vec<u8>, FieldTooLong> {
    if !crate::record::billing::record_valid(record) {
        return Err(FieldTooLong);
    }
    let mut w = Writer::new();
    if record.recipe == crate::recipe::Recipe::V9 {
        w.body_limit = crate::record::billing::BILLING_RECORD_BYTES;
    }
    w.text(match record.recipe {
        crate::recipe::Recipe::V9 => JOURNAL_TAG_V9,
        crate::recipe::Recipe::V8 => JOURNAL_TAG_V8,
        crate::recipe::Recipe::V7 => JOURNAL_TAG_V7,
        crate::recipe::Recipe::V6 => JOURNAL_TAG_V6,
        crate::recipe::Recipe::V5 => JOURNAL_TAG,
        _ => JOURNAL_TAG_V4,
    });
    w.text(record.recipe.name());
    if let crate::recipe::Recipe::V2 { currency, .. } = &record.recipe {
        w.text(currency);
    }
    w.num(record.seq);
    if record.recipe.is_link() {
        // The link line's fixed header: both fingerprints as 32 raw bytes (the genesis
        // predecessor as zeros), then the date it was linked. No signature: a stamp vouches.
        w.bytes(&link_bytes(&record.prev_hash).0);
        w.bytes(&link_bytes(&record.hash).0);
        w.num(record.chained_ms);
    } else {
        w.text(&record.prev_hash);
        w.text(&record.hash);
        w.opt_text(record.signature.as_deref());
        w.opt_text(record.key_id.as_deref());
    }
    w.text(crate::record::subject_tag(&record.subject));
    w.text_fmt(format_args!("{}", SubjectValue(&record.subject)));
    w.num(record.what.unit_key.get());
    w.num(record.what.incarnation);
    w.text(record.what.op_class.as_str());
    w.opt_text(record.what.destination.as_deref());
    w.opt_num(record.what.parent.map(UnitKey::get));
    w.opt_text(record.what.pre_hook_head.as_deref());
    w.opt_text(record.what.post_hook_head.as_deref());
    w.num(record.wall);
    w.num(record.mono);
    w.num(record.node);
    w.text(record.origin_kind);
    w.text_fmt(format_args!("{}", OutcomeTag(record.outcome.unit_end)));
    w.opt_text(record.outcome.step.map(step_tag));
    w.text(finish_tag(record.outcome.finish));
    w.num(u64::from(record.outcome.hook_failed));
    w.text_fmt(format_args!("{}", record.outcome.emission_delta));
    w.num(u64::from(record.outcome.stale_policy));
    w.num(record.usage.lines.len() as u64);
    for line in &record.usage.lines {
        w.text(line.class.as_str());
        if record.recipe.exact_quantities() {
            w.text_fmt(format_args!("{}", line.quantity));
        } else {
            w.num(line.quantity.whole_u64().map_err(|_| FieldTooLong)?);
        }
        write_source(&mut w, &line.source);
        w.num(u64::from(line.estimated));
    }
    w.num(u64::from(record.usage.tier_bp));
    w.num(u64::from(record.usage.fee_count));
    match record.recipe {
        crate::recipe::Recipe::V2 {
            legacy_rate_card_version,
            ..
        }
        | crate::recipe::Recipe::V4 {
            legacy_rate_card_version,
        } => w.num(legacy_rate_card_version),
        crate::recipe::Recipe::V5
        | crate::recipe::Recipe::V6
        | crate::recipe::Recipe::V7
        | crate::recipe::Recipe::V8
        | crate::recipe::Recipe::V9 => {
            w.num(u64::from(record.usage.rate_card_version.is_some()));
            if let Some(key) = &record.usage.rate_card_version {
                w.bytes(key);
            }
        }
    }
    w.text(&record.usage.bucket_chain_ref);
    let c = &record.controls;
    w.opt_text(c.hold_ref.as_deref());
    w.opt_text(c.settle_ref.as_deref());
    w.opt_text(c.slice_ref.as_deref());
    w.opt_text(c.lease_ref.as_deref());
    w.num(c.lease_epoch);
    w.num(c.policy_epoch);
    w.num(c.hooks_applied.len() as u64);
    for hook in &c.hooks_applied {
        w.text(&hook.hook);
        w.text(hook.head.as_str());
        w.num(u64::from(hook.failed));
    }
    w.num(u64::from(c.replayed));
    w.num(c.children.len() as u64);
    for child in &c.children {
        w.num(child.get());
    }
    w.opt_text(record.correlation_hash.as_deref());
    if record.recipe.carries_unit_facts() {
        write_unit_facts(
            &mut w,
            &record.unit,
            record.recipe == crate::recipe::Recipe::V9,
        );
    }
    let bytes = w.finish()?;
    if record.recipe == crate::recipe::Recipe::V9
        && bytes.len() > crate::record::billing::BILLING_RECORD_BYTES
    {
        return Err(FieldTooLong);
    }
    Ok(bytes)
}

/// A link line's fingerprint text as its 32 body bytes. Every link line [`crate::link`] builds holds
/// 64 lowercase hex characters here, and the genesis predecessor the empty text (zeros).
fn link_bytes(text: &str) -> crate::link::Fingerprint {
    let parsed = crate::link::Fingerprint::from_hex(text);
    debug_assert!(parsed.is_some(), "a link line holds a fingerprint");
    parsed.unwrap_or(crate::link::Fingerprint::ZERO)
}

/// The `v7` tail, in the recipe's order.
fn write_unit_facts(w: &mut Writer, unit: &crate::record::UnitFacts, billing: bool) {
    w.num(unit.wall_ms);
    w.text(&unit.attribution);
    w.bytes(&unit.boot_nonce);
    w.num(u64::from(unit.status));
    w.num(unit.ttft_us);
    w.num(unit.total_us);
    w.num(unit.attempts_used().count() as u64);
    for attempt in unit.attempts_used() {
        w.text(attempt.outcome.as_str());
        w.text(&attempt.target);
        w.text(&attempt.reason);
        w.num(attempt.us);
    }
    w.num(u64::from(unit.attempts_total));
    // The records tail (§3.5), in the recipe's order and only when the record keeps one: a body
    // without it ends here, as every `v7` body written before the tail existed does. A body that
    // goes on to a delivery tail frames the records tail first, empty or not, so the delivery
    // tail (and the minted-via tail) always stands at one place.
    let records = &unit.records;
    if billing
        || !records.is_empty()
        || unit.delivery.is_some()
        || unit.minted_via.is_some()
        || unit.delegate.is_some()
    {
        if billing {
            w.num(u64::from(records.user.is_some()));
            w.text(records.user.as_deref().unwrap_or(""));
        } else {
            w.opt_text(records.user.as_deref());
        }
        w.num(records.labels.len() as u64);
        for (name, value) in &records.labels {
            w.text(name);
            w.text(value);
        }
    }
    if billing {
        if let Some(billing) = &unit.billing {
            billing.visit(w);
        }
    }
    // The delivery tail, last: its state, its reason (empty when `whole`) and its body bytes.
    if let Some(delivery) = &unit.delivery {
        w.text(delivery.state());
        w.text(delivery.reason().unwrap_or(""));
        w.num(delivery.body_bytes());
    }
    // The minted-via tail, last of all: its mark (which no delivery state is), the issuing
    // provider and the client.
    if let Some(minted) = &unit.minted_via {
        w.text(crate::record::MINTED_VIA_MARK);
        w.text(&minted.issuer);
        w.text(&minted.client);
    }
    // The delegate tail, after the minted-via tail: its mark, the token id, the ancestor ids, the
    // expiry, the audience, the ceiling and the scope digest (A2 v2 section 9).
    if let Some(delegate) = &unit.delegate {
        w.text(crate::record::DELEGATE_MARK);
        w.text(&delegate.id);
        w.num(delegate.chain.len() as u64);
        for id in &delegate.chain {
            w.text(id);
        }
        w.num(delegate.exp);
        w.opt_text(delegate.audience.as_deref());
        w.num(u64::from(delegate.ceiling.is_some()));
        w.num(delegate.ceiling.unwrap_or(0));
        w.bytes(&delegate.scope_digest);
    }
}

fn write_source(w: &mut Writer, source: &QuantitySource) {
    match source {
        QuantitySource::Count => w.num(0),
        QuantitySource::TransportUnits => w.num(1),
        QuantitySource::KernelElapsedMono => w.num(2),
        QuantitySource::KernelBytes { divisor } => {
            w.num(3);
            w.num(*divisor);
        }
        QuantitySource::KernelFrames { factor } => {
            w.num(4);
            w.num(*factor);
        }
        QuantitySource::Locator { direction, ptr } => {
            w.num(5);
            w.text(direction_tag(*direction));
            w.text(ptr.as_str());
        }
        QuantitySource::PlaneCount { content_fact_key } => {
            w.num(6);
            w.text(content_fact_key);
        }
    }
}

/// The body writer. A text longer than `limit` (the length prefix's own bound, `u32::MAX`, outside
pub(crate) struct Writer {
    out: Vec<u8>,
    limit: usize,
    body_limit: usize,
    too_long: bool,
}

impl Writer {
    fn new() -> Self {
        Writer::within(u32::MAX as usize)
    }

    pub(crate) fn within(limit: usize) -> Self {
        Writer {
            out: Vec::new(),
            limit,
            body_limit: usize::MAX,
            too_long: false,
        }
    }

    pub(crate) fn text(&mut self, s: &str) {
        self.bytes(s.as_bytes());
    }

    /// A text field formatted straight into the body: the same bytes as [`Writer::text`] over the
    /// formatted string, with no string built first.
    pub(crate) fn text_fmt(&mut self, value: std::fmt::Arguments<'_>) {
        /// Formats into the body's bytes.
        struct Onto<'a>(&'a mut Vec<u8>, usize);
        impl std::fmt::Write for Onto<'_> {
            fn write_str(&mut self, s: &str) -> std::fmt::Result {
                if s.len() > self.1.saturating_sub(self.0.len()) {
                    return Err(std::fmt::Error);
                }
                self.0.extend_from_slice(s.as_bytes());
                Ok(())
            }
        }
        let prefix = self.out.len();
        if self.too_long || self.body_limit.saturating_sub(prefix) < 4 {
            self.too_long = true;
            return;
        }
        self.out.extend_from_slice(&[0; 4]);
        if std::fmt::Write::write_fmt(&mut Onto(&mut self.out, self.body_limit), value).is_err() {
            self.out.truncate(prefix);
            self.too_long = true;
            return;
        }
        let len = self.out.len() - prefix - 4;
        match u32::try_from(len).ok().filter(|_| len <= self.limit) {
            Some(len) => self.out[prefix..prefix + 4].copy_from_slice(&len.to_be_bytes()),
            None => {
                self.out.truncate(prefix);
                self.too_long = true;
            }
        }
    }

    pub(crate) fn bytes(&mut self, bytes: &[u8]) {
        if self.too_long
            || bytes.len().saturating_add(4) > self.body_limit.saturating_sub(self.out.len())
        {
            self.too_long = true;
            return;
        }
        match u32::try_from(bytes.len())
            .ok()
            .filter(|_| bytes.len() <= self.limit)
        {
            Some(len) => {
                self.out.extend_from_slice(&len.to_be_bytes());
                self.out.extend_from_slice(bytes);
            }
            None => self.too_long = true,
        }
    }

    pub(crate) fn num(&mut self, n: u64) {
        if self.too_long || self.body_limit.saturating_sub(self.out.len()) < 8 {
            self.too_long = true;
            return;
        }
        self.out.extend_from_slice(&n.to_be_bytes());
    }

    /// The body, or [`FieldTooLong`] when any text did not fit.
    pub(crate) fn finish(self) -> Result<Vec<u8>, FieldTooLong> {
        if self.too_long {
            return Err(FieldTooLong);
        }
        Ok(self.out)
    }

    fn opt_text(&mut self, s: Option<&str>) {
        match s {
            None => self.num(0),
            Some(s) => {
                self.num(1);
                self.text(s);
            }
        }
    }

    fn opt_num(&mut self, n: Option<u64>) {
        match n {
            None => self.num(0),
            Some(n) => {
                self.num(1);
                self.num(n);
            }
        }
    }
}
