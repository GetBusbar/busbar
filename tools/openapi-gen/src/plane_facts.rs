// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What the document takes from the planes: the units they declare, the scope kinds, the kind of
//! core's own member set table and the words of their member sets. Nothing else in it is a plane's;
//! every form around these words is core's.
//!
//! The generator reads them from the planes seated in its process. The engine workspace holds no
//! plane, so there the committed document itself says them ([`PlaneFacts::stated_by`]) and the whole
//! document is generated around them. That judges everything core owns. The facts themselves are the
//! planes', judged where the planes are: dist/default's `served_openapi_equals_committed_file`.

use std::cell::RefCell;
use std::collections::BTreeSet;

use busbar_contract::member_set::MemberSetWords;
use serde_json::Value;

/// The pointer a plane declares when its member sets sit directly in its block.
const DIRECT_SET_PATH: &str = "/*";

#[derive(Clone, Debug)]
pub(crate) struct PlaneFacts {
    /// Every unit a limit or a budget may count, in the registry's order.
    pub units: Vec<&'static str>,
    /// The kind of core's own member set table; empty where no plane declares one.
    pub table_kind: &'static str,
    /// Every scope kind a plane declares.
    pub scope_kinds: BTreeSet<&'static str>,
    /// The words of every plane whose member sets sit directly in its block, in plane order.
    pub set_words: Vec<MemberSetWords>,
}

thread_local! {
    /// The facts [`with`] generates around, in place of the seated planes'.
    static STATED: RefCell<Option<PlaneFacts>> = const { RefCell::new(None) };
}

/// Runs `generate` around `facts` instead of the planes seated in this process.
pub(crate) fn with<T>(facts: PlaneFacts, generate: impl FnOnce() -> T) -> T {
    struct Restore(Option<PlaneFacts>);
    impl Drop for Restore {
        fn drop(&mut self) {
            STATED.with_borrow_mut(|stated| *stated = self.0.take());
        }
    }
    let _restore = Restore(STATED.replace(Some(facts)));
    generate()
}

/// The facts the document is generated around now.
pub(crate) fn current() -> PlaneFacts {
    STATED
        .with_borrow(Clone::clone)
        .unwrap_or_else(PlaneFacts::seated)
}

/// A word of the document for the process, as the kernel keeps a declared one.
fn word(text: &str) -> &'static str {
    Box::leak(Box::<str>::from(text))
}

impl PlaneFacts {
    /// The facts of the planes seated in this process.
    fn seated() -> Self {
        let mut units = Vec::new();
        busbar_kernel::governance::units::each_unit_name(|unit| units.push(unit));
        let planes = busbar_kernel::plane_driver::registry::plane_decls();
        Self {
            units,
            table_kind: busbar_kernel::endpoints::core_table_kind(),
            scope_kinds: planes
                .iter()
                .flat_map(|plane| plane.scope_kinds.iter().copied())
                .collect(),
            set_words: planes
                .iter()
                .filter(|plane| {
                    plane.member_set_paths.contains(&DIRECT_SET_PATH)
                        && !plane.config_section.is_empty()
                })
                .map(|plane| plane.words)
                .collect(),
        }
    }

    /// The facts `document` states, each read from the one place named here. A document altered in
    /// another place that repeats a fact is then not the one generated around it.
    pub(crate) fn stated_by(document: &Value) -> Result<Self, String> {
        let forms = &document["x-busbar-config-schemas"];
        let defs = forms["schema"]["$defs"]
            .as_object()
            .ok_or("it has no x-busbar-config-schemas.schema.$defs")?;
        let words = |value: &Value, what: &str| -> Result<Vec<&'static str>, String> {
            value
                .as_array()
                .and_then(|items| items.iter().map(|item| item.as_str().map(word)).collect())
                .ok_or_else(|| format!("{what} is not a list of words"))
        };
        // The budget form lists the units (`of`) and what a downgrade requires (the scope key first).
        let budget = defs
            .get("Limit")
            .and_then(|limit| limit["oneOf"].as_array())
            .and_then(|forms| forms.iter().find(|form| form["required"][0] == "budget"))
            .ok_or("its Limit has no budget form")?;
        let units = words(
            &budget["properties"]["of"]["enum"],
            "the budget form's `of`",
        )?;
        let downgrade = words(
            &budget["allOf"][0]["then"]["required"],
            "what a downgrade requires",
        )?;
        let table_kind = match downgrade.as_slice() {
            [kind, "downgrade_to"] => *kind,
            ["downgrade_to"] => "",
            other => return Err(format!("a downgrade requires {other:?}")),
        };
        let scope_kinds = words(
            &forms["declared_plane_scope_kinds"],
            "declared_plane_scope_kinds",
        )?;
        // One family of tables per plane: `<Set>BreakerTrip` and its siblings, and the `<Sets>` map.
        let mut set_words = Vec::new();
        for set in defs
            .keys()
            .filter_map(|def| def.strip_suffix("BreakerTrip"))
        {
            let entry = format!("#/$defs/{set}Document");
            let (sets, map) = defs
                .iter()
                .find(|(_, def)| def["additionalProperties"]["$ref"] == *entry)
                .ok_or_else(|| format!("no definition maps names to {entry}"))?;
            let noun = map["x-busbar-runtime-validation"]
                .as_str()
                .and_then(|text| text.split_once("before per-"))
                .and_then(|(_, rest)| rest.split_once(" hooks,"))
                .map(|(noun, _)| noun)
                .ok_or_else(|| format!("{sets} does not say its set noun"))?;
            let member = defs
                .get(&format!("{set}RichMember"))
                .and_then(|def| def["required"][0].as_str())
                .ok_or_else(|| format!("{set}RichMember names no member"))?;
            set_words.push(MemberSetWords {
                set: word(noun),
                sets: word(sets),
                member: word(member),
                // The document writes no word for several members.
                members: word(member),
            });
        }
        Ok(Self {
            units,
            table_kind,
            scope_kinds: scope_kinds.into_iter().collect(),
            set_words,
        })
    }
}
