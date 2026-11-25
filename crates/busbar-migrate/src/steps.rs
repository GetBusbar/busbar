// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The chain: each step reads one grammar ([`Grammar`]) and writes the next, over the operator's
//! text (docs/design/migrate-chain.md). 1.6.0 ships one step, STEPS[0] = 1.5.5 -> 1
//! (MIGRATE-ON-BOOT §A7 "STEPS[0], enumerated").

use std::path::Path;

use crate::change::Change;
#[cfg(test)]
use crate::ops::Op;
use crate::templates::Template;
use crate::version::Grammar;
use crate::{
    absent_store, catalog, legacy_credentials, legacy_markers, migrate_1_6, overlay, patch, Facts,
    Refusal,
};

/// What a step reads beside the text, and what it plans besides it.
pub(crate) struct Work<'a> {
    /// config.yaml.
    pub(crate) path: &'a Path,
    /// The boot's facts.
    pub(crate) facts: &'a Facts,
    /// The 1.5.5 overlay 1b selected and read (`None`: a locked config, or not a 1.5.5 source).
    pub(crate) overlay: Option<&'a overlay::Read>,
    /// One line per change, for the boot's log (never a resolved value).
    pub(crate) report: &'a mut Vec<String>,
    /// The new providers catalog, when 1k plans one.
    pub(crate) catalog: Option<catalog::Planned>,
    /// The side table of 1.5.5 credential slots core marks at the migrating bind (LEGACY-KEYFILE-MARKER r2).
    pub(crate) marks: Vec<legacy_credentials::Mark>,
    /// The secret files the steps lift (a 1.5.5 provider URL's password), written before the text.
    pub(crate) secrets: Vec<crate::settle::SecretFile>,
    /// The grammar the running step reads.
    pub(crate) step: Grammar,
    /// Every change of the chain so far, typed (M2.8).
    pub(crate) changes: Vec<Change>,
    /// The report lines [`Work::record`] wrote, by index (the rest are pass lines).
    pub(crate) typed: Vec<usize>,
}

impl Work<'_> {
    /// Record one typed change of the running step, and its report line.
    #[cfg(test)]
    pub(crate) fn record(&mut self, change: Change) {
        self.typed.push(self.report.len());
        self.report.push(change.line());
        self.changes.push(change);
    }

    /// The patch writer under proof four, for a step's own passes: `after` (the edited
    /// `template` tree) is written over `text`, and every edit's path must be claimed by a change
    /// the running step recorded; then interpolation parity.
    ///
    /// # Errors
    /// VERIFY for an edit no change claims or a text the writer cannot keep; nothing is written.
    #[cfg(test)]
    pub(crate) fn rewrite(
        &self,
        text: &str,
        template: &Template,
        after: &busbar_contract::yaml::Value,
    ) -> Result<String, Refusal> {
        let step = self.step;
        let claimed = |path: &[String]| {
            self.changes
                .iter()
                .any(|change| change.step == step && change.claims(path))
        };
        let patched =
            patch::rewrite_claimed(text, template.tree(), after, "config.yaml", &claimed)?;
        if patched != text {
            template.parity(&patched, after, self.facts.env, "config.yaml")?;
        }
        Ok(patched)
    }
}

/// A step's typed passes: the format-`v` text in, the format-`v + 1` text out (patch-writer edits
/// only).
pub(crate) type Run = fn(&str, &mut Work<'_>) -> Result<String, Refusal>;

/// One step (MIGRATION FRAMEWORK M2.2): it reads grammar `from` and writes `to`. In order: its
/// op table (test builds only: [`crate::ops`]), then its typed passes (`run`, which refuses first what format `from`
/// never wrote). Once a release ships a step its conversion never changes.
#[derive(Clone, Copy)]
pub(crate) struct Step {
    /// The grammar the step reads.
    pub(crate) from: Grammar,
    /// The grammar it writes: format `n + 1` for a step from format `n`; format 0 for a shape older
    /// than format 0.
    pub(crate) to: Grammar,
    /// Its pure moves, removals, refusals and reports.
    #[cfg(test)]
    pub(crate) ops: &'static [Op],
    /// Its typed passes.
    pub(crate) run: Run,
}

impl Step {
    /// Run the step over `text`: the op table, written under proof four, then the typed passes.
    /// Every report line the passes push without a typed change becomes a [`Change::pass`].
    pub(crate) fn apply(&self, text: &str, work: &mut Work<'_>) -> Result<String, Refusal> {
        work.step = self.from;
        #[cfg(test)]
        let text = if self.ops.is_empty() {
            text.to_owned()
        } else {
            self.apply_ops(text, work)?
        };
        #[cfg(not(test))]
        let text = text.to_owned();
        let lines = work.report.len();
        let typed = work.typed.len();
        let text = (self.run)(&text, work)?;
        let passes: Vec<Change> = (lines..work.report.len())
            .filter(|at| !work.typed[typed..].contains(at))
            .map(|at| Change::pass(self.from, work.report[at].clone()))
            .collect();
        work.changes.extend(passes);
        Ok(text)
    }

    /// The op table over the template tree, written by the patch writer under proof four.
    #[cfg(test)]
    fn apply_ops(&self, text: &str, work: &mut Work<'_>) -> Result<String, Refusal> {
        let template = Template::read(text, work.facts.env, "config.yaml")?;
        let mut after = template.tree().clone();
        let busbar_contract::yaml::Value::Map(root) = &mut after else {
            // Not a mapping: nothing to move; the strict parse refuses it in its own words.
            return Ok(text.to_owned());
        };
        let mut changes = Vec::new();
        crate::ops::apply(root, self.ops, self.from, self.to, &mut |change| {
            changes.push(change)
        })?;
        for change in changes {
            work.record(change);
        }
        work.rewrite(text, &template, &after)
    }
}

/// The steps a chain runs and the format it ends at (M2.5: a test runs a longer one).
#[derive(Clone, Copy)]
pub(crate) struct Ladder<'s> {
    /// One step per format, from each format on the way.
    pub(crate) steps: &'s [Step],
    /// The format the chain writes.
    pub(crate) target: u64,
}

/// This busbar's ladder: [`STEPS`] to `CONFIG_FORMAT`.
pub(crate) const SHIPPED: Ladder<'static> = Ladder {
    steps: &STEPS,
    target: crate::CONFIG_FORMAT,
};

/// Indexed by the format a step reads; `STEPS.len()` is `CONFIG_FORMAT`. Step 0 is 1.5.5 -> 1: its
/// typed passes are the whole conversion, and its op table is empty.
pub(crate) const STEPS: [Step; 1] = [Step {
    from: Grammar::Format(0),
    to: Grammar::Format(1),
    #[cfg(test)]
    ops: &[],
    run: v0,
}];

/// 1.5.5 -> 1, in §A3's order: 1t reads the template and its interpolation; 1a refuses what no 1.5.5
/// document held (a pre-1.5.5 document never reaches this step: detection names it the 1.x shape,
/// [`crate::version::detect`]); 1b and 1c fold the 1.5.5 overlay 1b read into the operator's text (itself a patch
/// edit, checked by proof one), so core's passes read the folded document as template and
/// interpolation alike; 1d runs core's own passes, the boundary moves the installed plugins declare
/// ([`crate::moves`]), core's own key renames from data ([`crate::key_moves`]), writes the store 1.5.5
/// implied, writes the open chain (`auth.chain: [anonymous]`) 1.5.5 served for an
/// empty data chain in any spelling and writes the acceptance of each listener 1.5.5 served to the network in
/// plaintext ([`crate::carry_plaintext_listeners`], UD-22); 1k plans the providers catalog. The result is
/// the patch writer's, over the operator's text, checked by proof one (in the writer) and proof two
/// (interpolation parity); the boot's strict parse (proof three) judges it after the stamp. A
/// document that is not a mapping passes as written, and the stamp and the strict parse refuse it
/// in their own words.
fn v0(text: &str, work: &mut Work<'_>) -> Result<String, Refusal> {
    let template = Template::read(text, work.facts.env, "config.yaml")?;
    legacy_markers::refuse(template.resolved())?;
    legacy_credentials::refuse_marker(template.resolved())?;
    let folded;
    let (text, template) = match work.overlay {
        Some(read) => {
            folded = overlay::fold(text, read, work.facts.moves.legacy_term(), work.report)?;
            let template = Template::read(&folded, work.facts.env, "config.yaml")?;
            (folded.as_str(), template)
        }
        None => (text, template),
    };
    let mut after = template.tree().clone();
    if after.is_null() {
        after = busbar_contract::yaml::Value::Map(Vec::new());
    }
    let busbar_contract::yaml::Value::Map(root) = &mut after else {
        return Ok(text.to_owned());
    };
    // The lanes' 1.5.5 protocols are read (through the catalog 1.5.5 read) only when a legacy plane
    // converts a 1.5.5 rate card by them (`migrate_1_6::convert_by_protocol`).
    let protocols = if migrate_1_6::reads_protocols(template.resolved(), work.facts) {
        catalog::resolved(work.path, template.resolved(), work.facts)?
    } else {
        busbar_contract::yaml::Value::Null
    };
    migrate_1_6::run(
        root,
        template.resolved(),
        &protocols,
        work.facts,
        work.report,
    )?;
    crate::moves::run(root, &work.facts.moves, work.report)?;
    // Core's own former key spellings, from data (formats/1.5.5/key-moves.tsv), after the planes'
    // moves: a plane's declared 1.5.5 path is matched as 1.5.5 wrote it.
    crate::key_moves::run_shipped(
        root,
        &crate::moves::set_parents(&work.facts.moves),
        work.report,
    )?;
    // The values core named under a 1.5.5 spelling (hook signals, export streams and fields, style
    // words), from data (formats/1.5.5/value-moves.tsv).
    crate::value_moves::run_shipped(root, work.report)?;
    catalog::carry_empty_library(root, &work.facts.moves, work.report);
    crate::body_cap::copy_body_cap(root, work.facts.moves.legacy.as_ref(), work.report)?;
    crate::secret_instances::name_modules(root, work.report)?;
    crate::operator_token::report_operator_tokens(
        template.resolved(),
        &work.facts.operator,
        work.report,
    )?;
    match &work.facts.ephemeral_stores {
        Some(stores) => {
            absent_store::name_the_ephemeral_store(root, template.resolved(), stores, work.report)?;
        }
        None => absent_store::name_the_implied_store(root, template.resolved(), work.report),
    }
    crate::carry_plaintext_listeners(root, template.resolved(), work.report);
    work.catalog = catalog::plan(
        work.path,
        root,
        template.resolved(),
        work.facts,
        work.report,
    )?;
    let listed = catalog::resolved(work.path, template.resolved(), work.facts)?;
    legacy_credentials::bind_jwt_bearer(
        root,
        template.resolved(),
        &listed,
        &work.facts.moves,
        work.report,
        &mut work.marks,
    )?;
    crate::outbound_1_6::carry_plaintext_providers(
        root,
        template.resolved(),
        &listed,
        &work.facts.moves,
        work.report,
    );
    crate::outbound_1_6::carry_plaintext_token_urls(
        root,
        template.resolved(),
        &listed,
        &work.facts.moves,
        work.report,
    );
    crate::provider_userinfo::lift(
        root,
        template.resolved(),
        &listed,
        work.path,
        work.report,
        &mut work.secrets,
    )?;
    let patched = patch::rewrite(text, template.tree(), &after, "config.yaml")?;
    if patched != text {
        template.parity(&patched, &after, work.facts.env, "config.yaml")?;
    }
    Ok(patched)
}

#[cfg(test)]
#[path = "tests/steps_tests.rs"]
mod tests;
