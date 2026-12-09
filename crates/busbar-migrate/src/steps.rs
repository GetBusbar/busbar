// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The config conversion: busbar 1.6.0 ships one step, 1.5.5 -> 1 (MIGRATE-ON-BOOT §A7 "STEPS[0],
//! enumerated"), over the operator's text. [`convert`] runs it.

use std::path::Path;

use busbar_contract::yaml::{self, Value};

use crate::change::{Change, Grammar};
use crate::templates::Template;
use crate::{
    absent_store, catalog, legacy_credentials, legacy_markers, migrate_1_6, overlay, patch, Facts,
    Refusal,
};

/// What the step reads beside the text, and what it plans besides it.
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
    /// The secret files the step lifts (a 1.5.5 provider URL's password), written before the text.
    pub(crate) secrets: Vec<crate::settle::SecretFile>,
    /// Every change of the step, typed (M2.8).
    pub(crate) changes: Vec<Change>,
}

/// Run the 1.5.5 -> 1 step over `text`: its typed passes, then every report line they pushed
/// becomes a [`Change::pass`].
pub(crate) fn convert(text: &str, work: &mut Work<'_>) -> Result<String, Refusal> {
    let lines = work.report.len();
    let text = v0(text, work)?;
    let passes: Vec<Change> = (lines..work.report.len())
        .map(|at| Change::pass(Grammar::Format(0), work.report[at].clone()))
        .collect();
    work.changes.extend(passes);
    Ok(text)
}

/// 1.5.5 -> 1, in §A3's order: 1t reads the template and its interpolation; 1a refuses what no 1.5.5
/// document held (a pre-1.5.5 document, the 1.x shape, is refused UNSUPPORTED first); 1b and 1c
/// fold the 1.5.5 overlay 1b read into the operator's text (itself a patch edit, checked by proof one), so core's passes read the folded document as template and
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
    legacy_markers::refuse_1x(template.resolved(), work.facts)?;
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
    crate::outbound_1_6::carry_private_reach(
        root,
        template.resolved(),
        &listed,
        &work.facts.resolver,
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
    // Last of core's passes, over every instance block in its 1.6.0 place: a portless non-web URL at a
    // declared `fetch` endpoint position gets the port its module dialled (BND-OPERATOR-HOSTS (b)).
    crate::operator_url_ports::state_ports(
        root,
        &work.facts.moves.fetch_paths,
        &work.facts.moves.scheme_ports,
        work.report,
    );
    // Then the origins those instance blocks dial at a private address, in their `private_reach`.
    crate::private_reach::carry_instance_reach(
        root,
        &work.facts.moves.fetch_paths,
        &work.facts.resolver,
        work.report,
    );
    let patched = patch::rewrite(text, template.tree(), &after, "config.yaml")?;
    if patched != text {
        template.parity(&patched, &after, work.facts.env, "config.yaml")?;
    }
    Ok(correct_pools_comment(&patched))
}

/// The phrase the 1.5.5 shipped sample's comment carried, false in 1.6 (omitted = no pools).
const POOLS_COMMENT_1_5_5: &str = "allowed_pools omitted = ALL pools";

/// The words docs/configuration.md uses for the same fact.
const POOLS_COMMENT_1_6: &str = "allowed_pools omitted = NO pools (write [\"*\"] for all)";

/// Where the comment on `line` starts: a `#` at the line's start or after whitespace, outside a
/// quoted span. A line whose quotes this cannot read (an apostrophe in a plain scalar) yields a
/// later `#` or none: the text is then left as written.
fn comment_start(line: &str) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut quote: Option<u8> = None;
    let mut at = 0;
    while at < bytes.len() {
        let byte = bytes[at];
        match quote {
            Some(b'"') if byte == b'\\' => at += 1,
            Some(open) if byte == open => quote = None,
            Some(_) => {}
            None if byte == b'"' || byte == b'\'' => quote = Some(byte),
            None if byte == b'#' && (at == 0 || bytes[at - 1].is_ascii_whitespace()) => {
                return Some(at);
            }
            None => {}
        }
        at += 1;
    }
    None
}

/// Correct, in `text`, the 1.5.5 shipped sample's comment `allowed_pools omitted = ALL pools`: only
/// that exact phrase, only after a comment's `#`, every other byte as written (the comment just
/// grows). It is written once, over the finished text, not per key. A rewrite that would change
/// what the document reads as (a `#` line inside a block scalar) is not made.
fn correct_pools_comment(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 64);
    for line in text.split_inclusive('\n') {
        match comment_start(line) {
            Some(at) if line[at..].contains(POOLS_COMMENT_1_5_5) => {
                out.push_str(&line[..at]);
                out.push_str(&line[at..].replace(POOLS_COMMENT_1_5_5, POOLS_COMMENT_1_6));
            }
            _ => out.push_str(line),
        }
    }
    let reads = |source: &str| yaml::from_str::<Value>(source).ok();
    match (reads(text), reads(&out)) {
        (Some(before), Some(after)) if yaml::same_tree(&before, &after) => out,
        _ => text.to_owned(),
    }
}

#[cfg(test)]
#[path = "tests/steps_tests.rs"]
mod tests;
