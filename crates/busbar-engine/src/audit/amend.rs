// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The node's amendment chain (rc1's `NodeAmendments`): one amendment per content access it is told of, each hashed
//! over the one before it and journaled as an `amend.v1` Access frame. Nothing in this build reports a hook's or an
//! export's access yet, so the chain of a running node stays empty. A read is confirmed only once the journal holds
//! its frames; a batch the journal refuses leaves the chain as it was. The newest [`RETAINED`] are held in memory for
//! `GET /verify`. Field names are recorded, never their values.

use std::collections::VecDeque;

use super::body::{hex, Preimage};
use super::{now_ms, Ledger, State};
use crate::journal::{Body, Class};

/// The frames' leading tag, and the one class written (rc1's `AmendClass::Access`).
const AMENDED: &str = "amend.v1";
const ACCESS: &str = "access";
/// rc1's `AMENDMENTS_RETAINED`.
const RETAINED: usize = 1000;
/// What read the content (rc1's `Reader`).
const HOOK: &str = "hook";
const EXPORT: &str = "export";

/// A content access the journal did not confirm (rc1's `AmendPersistError`): what it was for must not go ahead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Unconfirmed;

/// One content access to record: `name` was handed `fields` of `principal`'s content (`None`: the arrival's) under
/// `op`, at `wall` seconds.
#[derive(Clone, Copy, Debug)]
struct ReadFact<'a> {
    reader: &'static str,
    name: &'a str,
    principal: Option<&'a str>,
    op: &'a str,
    fields: &'a [&'a str],
    wall: u64,
}

#[derive(Debug)]
struct Amendment {
    seq: u64,
    reader: &'static str,
    name: String,
    principal: Option<String>,
    op: String,
    fields: Vec<String>,
    wall: u64,
    prev: String,
    hash: String,
}

impl Amendment {
    /// Who the content belongs to, as rc1's `subject_fields`.
    fn subject(&self) -> [&str; 2] {
        self.principal
            .as_deref()
            .map_or(["arrival", ""], |id| ["principal", id])
    }

    /// rc1's `AmendChain::digest_of`.
    fn digest(&self) -> String {
        let [tag, value] = self.subject();
        let mut p = Preimage(Vec::new());
        p.bytes(self.prev.as_bytes()).num(self.seq);
        for text in [ACCESS, self.reader, &self.name, tag, value, &self.op] {
            p.bytes(text.as_bytes());
        }
        p.num(u64::try_from(self.fields.len()).unwrap_or(u64::MAX));
        for field in &self.fields {
            p.bytes(field.as_bytes());
        }
        p.num(self.wall);
        hex(&busbar_crypto::sha256(&p.0))
    }

    /// The journal body.
    fn body(&self) -> Vec<u8> {
        let [tag, value] = self.subject();
        let mut b = Body::default();
        b.text(AMENDED).num(self.seq);
        b.text(&self.prev).text(&self.hash);
        for text in [ACCESS, self.reader, &self.name, tag, value, &self.op] {
            b.text(text);
        }
        b.num(u64::try_from(self.fields.len()).unwrap_or(u64::MAX));
        for field in &self.fields {
            b.text(field);
        }
        b.num(self.wall);
        b.finish()
    }
}

/// The chain: the newest amendments, whether older ones have left the window, and the last one's position and hash.
#[derive(Debug, Default)]
pub(super) struct Amendments {
    recent: VecDeque<Amendment>,
    released: bool,
    last: u64,
    tail: String,
}

impl Amendments {
    /// `facts` sealed in order after the chain's tail, the chain itself unchanged until they are [`Self::hold`]ed.
    /// `None`: the sequence is exhausted.
    fn seal(&self, facts: &[ReadFact<'_>]) -> Option<Vec<Amendment>> {
        let mut seq = self.last;
        let mut sealed: Vec<Amendment> = Vec::with_capacity(facts.len());
        for fact in facts {
            seq = seq.checked_add(1).filter(|seq| *seq < u64::MAX)?;
            let mut amendment = Amendment {
                seq,
                reader: fact.reader,
                name: fact.name.to_owned(),
                principal: fact.principal.map(str::to_owned),
                op: fact.op.to_owned(),
                fields: fact.fields.iter().map(|&field| field.to_owned()).collect(),
                wall: fact.wall,
                prev: sealed.last().map_or(&self.tail, |a| &a.hash).clone(),
                hash: String::new(),
            };
            amendment.hash = amendment.digest();
            sealed.push(amendment);
        }
        Some(sealed)
    }

    /// Takes `sealed` as the chain's newest; the oldest past [`RETAINED`] leave the window.
    fn hold(&mut self, sealed: Vec<Amendment>) {
        for amendment in sealed {
            if self.recent.len() == RETAINED {
                self.recent.pop_front();
                self.released = true;
            }
            self.last = amendment.seq;
            self.tail.clone_from(&amendment.hash);
            self.recent.push_back(amendment);
        }
    }

    /// The first break in the held window, in rc1's words (`AuditBreak`): from the genesis until an amendment leaves
    /// the window, then every link before any digest, and always to the tail.
    pub(super) fn verify(&self) -> Option<String> {
        let first = self.recent.front().filter(|_| self.released);
        let (mut prev, mut next) = first.map_or(("", 1), |a| (a.prev.as_str(), a.seq));
        let unlinked = |at: usize| {
            Some(format!("the audit record at index {at} does not point at its predecessor — a record was INSERTED, REMOVED or REORDERED here"))
        };
        let mut edited = None;
        for (at, a) in (1..).zip(&self.recent) {
            if a.prev != prev {
                return unlinked(at);
            }
            if a.seq != next {
                return Some(format!("the audit record at index {at} points at its predecessor but is numbered {} where {next} follows — it was RENUMBERED", a.seq));
            }
            if edited.is_none() && a.digest() != a.hash {
                edited = Some(format!("the audit record at index {at} does not hash to its own fields — it was EDITED"));
                if !self.released {
                    return edited;
                }
            }
            (prev, next) = (a.hash.as_str(), a.seq.saturating_add(1));
        }
        if edited.is_none() && (prev != self.tail || next != self.last.saturating_add(1)) {
            return unlinked(self.recent.len());
        }
        edited
    }
}

/// The fields a hook call is handed, as its access names them (rc1's `HookAccess::fields`): the conversation
/// (`content`) and the caller (`identity`).
pub fn hook_fields(content: bool, identity: bool) -> &'static [&'static str] {
    match (content, identity) {
        (true, true) => &["content", "identity"],
        (true, false) => &["content"],
        (false, true) => &["identity"],
        (false, false) => &[],
    }
}

impl Ledger {
    /// Records that each hook of `names` is about to be handed `principal`'s content, identity or both under `op` (the
    /// ingress protocol). No hook call is recorded yet: a caller awaits this before the hook runs, and on an error or a
    /// timeout does not run it.
    /// A call handed nothing records nothing.
    pub async fn hook_reads(
        &self,
        names: &[&str],
        principal: Option<&str>,
        op: &str,
        content: bool,
        identity: bool,
    ) -> Result<(), Unconfirmed> {
        let fields = hook_fields(content, identity);
        if fields.is_empty() {
            return Ok(());
        }
        let wall = now_ms() / 1000;
        let facts = names.iter().map(|&name| ReadFact {
            reader: HOOK,
            name,
            principal,
            op,
            fields,
            wall,
        });
        let facts: Vec<_> = facts.collect();
        self.record_reads(&facts).await
    }

    /// Records that each export sink of `handed` (its module, the names of the members in its record) was handed a
    /// record under `op`. An error fails the capture's integrity.
    pub async fn export_reads(
        &self,
        op: &str,
        handed: &[(&str, Vec<&str>)],
    ) -> Result<(), Unconfirmed> {
        let wall = now_ms() / 1000;
        let facts = handed.iter().map(|(name, fields)| ReadFact {
            reader: EXPORT,
            name,
            principal: None,
            op,
            fields,
            wall,
        });
        let facts: Vec<_> = facts.collect();
        self.record_reads(&facts).await
    }

    /// Records `facts`, one amendment each, as one journal run, and waits until the journal holds it (rc1's
    /// `record_reads`). A run the journal does not take leaves the chain as it was. Dropping the wait (a caller's
    /// deadline) keeps the staged frames for the next commit.
    async fn record_reads(&self, facts: &[ReadFact<'_>]) -> Result<(), Unconfirmed> {
        if facts.is_empty() {
            return Ok(());
        }
        if self.wal.get().is_none() {
            return Err(Unconfirmed);
        }
        let at = {
            let mut state = self.state();
            let State {
                chain, amendments, ..
            } = &mut *state;
            let sealed = amendments.seal(facts).ok_or(Unconfirmed)?;
            let run = sealed.iter().map(|a| (Class::Access, a.wall, a.body()));
            let at = chain.stage(run.collect()).ok_or(Unconfirmed)?;
            amendments.hold(sealed);
            at
        };
        self.confirm(at).await.map_err(|_| Unconfirmed)
    }
}

#[cfg(test)]
#[path = "amend_tests.rs"]
mod tests;
