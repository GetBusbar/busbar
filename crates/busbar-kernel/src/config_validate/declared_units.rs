// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What the admitted plane images declared they bill, as a present rate card is judged against it
//! (architecture ruling 2: core asks the plane what it bills). Core names no plane here: each row is an
//! instance name, the classes its image described (`D_USAGE_CLASS`) and whether it declared legacy
//! names (`D_LEGACY_CLASS`), which makes it the plane an unqualified rate card lane belongs to. The rows
//! come from the composition root, read from the images the configuration read admitted, never
//! from a built-in table.

use std::any::Any;
use std::collections::{BTreeMap, BTreeSet};

use busbar_kernel_ledger::cost::{flat_rate_card_present, split_plane_lane};

use crate::config::{RateEntryCfg, RootCfg};
use crate::diagnostics::coded;

/// One admitted plane instance's declared billable classes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlaneUnits {
    /// The instance's name: the `<plane>` of a plane-qualified rate card key.
    pub instance: String,
    /// The top-level section its block (and so its own `rate_card:`) is written under: its root
    /// term, else its instance name.
    pub section: String,
    /// Every billable class its image declared at describe, in declared order.
    pub classes: Vec<String>,
    /// The classes of [`Self::classes`] its image declared price-optional (`UC_PRICE_OPTIONAL`,
    /// INTERFACE-MOVE row 10): a present rate card may leave one unpriced, and it then costs nothing.
    pub price_optional: Vec<String>,
    /// Whether its image declared legacy names (`D_LEGACY_CLASS`): an unqualified rate card lane (a
    /// 1.5.5 lane) belongs to it.
    pub legacy: bool,
}

impl PlaneUnits {
    /// The classes a rate card entry prices under its `units:`: every declared class except core's fee
    /// units (priced by `fees`).
    pub fn priced_classes(&self) -> impl Iterator<Item = &str> + '_ {
        self.classes.iter().map(String::as_str).filter(|class| {
            !matches!(
                *class,
                busbar_contract::plane::PER_REQUEST | busbar_contract::plane::PER_SESSION
            )
        })
    }
}

/// The composition root's answer for one configuration read: the declared units of the plane
/// images that read admitted. `context` is the read's root context
/// (`GrammarField::read_context`), `None` for a read prepared without one. `Err` is why the images
/// could not be read.
pub type DeclaredUnits =
    fn(context: Option<&(dyn Any + Send + Sync)>) -> Result<Vec<PlaneUnits>, String>;

static DECLARED_UNITS: std::sync::OnceLock<DeclaredUnits> = std::sync::OnceLock::new();

/// Install the composition root's [`DeclaredUnits`]. Installed once per process; the first
/// installation stands.
pub fn install_declared_units(declared: DeclaredUnits) {
    let _ = DECLARED_UNITS.set(declared);
}

/// What the plane images the read `cfg` admitted declared, by the composition root's
/// [`DeclaredUnits`] (its root context): `None` when the root installed none, `Err` why the images
/// could not be read.
pub(super) fn admitted_units(cfg: &RootCfg) -> Option<Result<Vec<PlaneUnits>, String>> {
    let declared = DECLARED_UNITS.get()?;
    Some(declared(cfg.grammar.read_context().as_deref()))
}

/// Fail closed (#42): a PRESENT rate card is the whole rate card, so every lane of a plane whose rate card is
/// present must price each price-required class that plane's image declared (a price-optional one may
/// stay unpriced and is free, INTERFACE-MOVE row 10). A lane the rate card is silent on refuses the
/// configuration (validate, apply and boot), naming the plane, the classes and the rate card entry;
/// an entry the rate card names that is silent on a price-required class is `judge_plane_rate_card`'s
/// one refusal, not judged twice here (one judge per fact): a session whose usage cannot be priced is
/// never served. A plane whose rate card is absent is not judged (usage pricing off, as in 1.5.5; its
/// usage is the accepted-usage rule's, never priced at 0). `admitted` is [`admitted_units`] of the
/// read; `judged` are the rate card keys (`<plane>` of `<plane><SEP><lane>`, `""` for unqualified
/// lanes) whose lanes `judge_plane_rate_card` judged, so a lane of theirs the rate card leaves out is
/// its one BUSBAR-3118 line with the paste-ready stub, never judged again here; `lanes` are the
/// configured lanes.
pub(super) fn judge_declared_units(
    admitted: Option<Result<Vec<PlaneUnits>, String>>,
    judged: &BTreeSet<&str>,
    rate_card: &BTreeMap<String, RateEntryCfg>,
    lanes: &[String],
    errors: &mut Vec<String>,
) {
    let Some(admitted) = admitted else {
        return;
    };
    let planes = match admitted {
        Ok(planes) => planes,
        Err(why) => {
            errors.push(
                coded::config_rate_card_invalid(format!(
                    "rate_card cannot be judged against the billable classes the admitted planes \
                     declare: {why}"
                ))
                .into(),
            );
            return;
        }
    };
    for plane in &planes {
        // A plane's own rate card is keyed by its instance (`<instance><SEP><lane>`, written under its
        // section); the legacy plane also owns the unqualified lanes of a root (1.5.5) rate card.
        let owners = std::iter::once(plane.instance.as_str()).chain(plane.legacy.then_some(""));
        for own in owners {
            judge_owner(plane, own, judged.contains(own), rate_card, lanes, errors);
        }
    }
}

/// [`judge_declared_units`] for the lanes `plane` owns under the rate card key `own` (its instance, or
/// `""` for the unqualified lanes of the legacy plane). `judged`: `judge_plane_rate_card` judged
/// `own`'s lanes.
fn judge_owner(
    plane: &PlaneUnits,
    own: &str,
    judged: bool,
    rate_card: &BTreeMap<String, RateEntryCfg>,
    lanes: &[String],
    errors: &mut Vec<String>,
) {
    // One judge per fact (designer 1A review 22:12, r5, r1 covers it): `judge_plane_rate_card`
    // refuses every lane of `own` the present rate card leaves out, over the same configured lanes and
    // the same presence rule, in one BUSBAR-3118 line carrying the paste-ready stub; the lanes the
    // rate card names are its alone (r1, below). Nothing of `own` is left for this judge.
    if judged {
        return;
    }
    let present = if own.is_empty() {
        flat_rate_card_present(
            rate_card
                .keys()
                .filter(|key| busbar_kernel_ledger::cost::split_measurement_lane(key).is_none())
                .map(|key| split_plane_lane(key).0),
        )
    } else {
        rate_card.keys().any(|key| split_plane_lane(key).0 == own)
    };
    if !present {
        return;
    }
    let keys: BTreeSet<&str> = lanes
        .iter()
        .chain(rate_card.keys())
        .map(String::as_str)
        .filter(|key| {
            let (plane, lane) = split_plane_lane(key);
            plane == own && !lane.is_empty()
        })
        .collect();
    for key in keys {
        // One judge per fact (designer 1A review 21:51, r1): a lane the rate card NAMES is
        // `judge_plane_rate_card`'s, which reads the plane's price-optional classes once at config
        // apply and refuses a price-required class the lane leaves unpriced. This judge refuses
        // only a lane the present rate card leaves out.
        if rate_card.contains_key(key) {
            continue;
        }
        let lane = split_plane_lane(key).1;
        // A class the image declared price-optional may stay unpriced: it is free (INTERFACE-MOVE row 10).
        let missing: Vec<&str> = plane
            .priced_classes()
            .filter(|class| {
                !plane
                    .price_optional
                    .iter()
                    .any(|optional| optional == class)
            })
            .collect();
        if missing.is_empty() {
            continue;
        }
        let path = if own.is_empty() {
            format!("rate_card['{lane}']")
        } else {
            format!("{}.rate_card['{lane}']", plane.section)
        };
        let classes = missing.join(", ");
        errors.push(
            coded::config_rate_card_invalid(format!(
                "{path} is missing, so it prices none of class(es) {classes}, which plane \
                 `{instance}` declares for this lane: a present rate card is AUTHORITATIVE and \
                 COMPLETE, and usage it cannot price is never served. Price each under \
                 {path}.units (0 explicitly makes a class free), or remove the rate card to turn \
                 usage pricing off",
                instance = plane.instance
            ))
            .into(),
        );
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "d")]
#[path = "tests/declared_units_tests.rs"]
mod tests;
