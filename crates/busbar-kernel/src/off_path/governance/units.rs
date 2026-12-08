// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Installing the unit sums the admitted planes declared (`governance::units`). Run by the start
//! stage with every admitted plane image's declaration, and by a test that needs a declaration of
//! its own; never per request.

use crate::governance::units::{
    declared_sums, publish, UnitSum, MAX_SUMS_PER_PLANE, MAX_SUM_CLASSES,
};

/// The words of core's own limit grammar: a sum may not take one, or a limit map could not say
/// which it meant. Core's three measures, the window key and the keys of a limit's other
/// settings.
const CORE_LIMIT_WORDS: [&str; 6] = [
    "requests",
    "budget",
    "concurrent",
    "per",
    "id",
    "enforcement",
];

/// Why a declared sum was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SumFault {
    /// The name is not `[a-z][a-z0-9_]{0,31}`.
    Name,
    /// The name is one of core's own limit words.
    CoreWord,
    /// The sum adds no class, or more than [`MAX_SUM_CLASSES`].
    Classes,
    /// A class is named twice in one sum.
    RepeatedClass,
    /// The plane declares the name twice with different content.
    Repeated,
    /// The plane declares more than [`MAX_SUMS_PER_PLANE`] sums.
    TooMany,
}

/// A sum's name grammar: `[a-z][a-z0-9_]{0,31}`.
#[must_use]
fn unit_name_ok(name: &str) -> bool {
    let mut bytes = name.bytes();
    name.len() <= 32
        && bytes.next().is_some_and(|first| first.is_ascii_lowercase())
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Judge one declared sum alone.
fn judge(sum: &UnitSum) -> Result<(), SumFault> {
    if !unit_name_ok(&sum.name) {
        return Err(SumFault::Name);
    }
    if CORE_LIMIT_WORDS.contains(&&*sum.name) {
        return Err(SumFault::CoreWord);
    }
    if sum.classes.is_empty() || sum.classes.len() > MAX_SUM_CLASSES {
        return Err(SumFault::Classes);
    }
    for (at, class) in sum.classes.iter().enumerate() {
        if sum.classes[..at].contains(class) {
            return Err(SumFault::RepeatedClass);
        }
    }
    Ok(())
}

/// Serialises [`install_unit_sums`].
static INSTALLING: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Add `sums` to the installed list. Every sum is judged first and nothing is installed
/// unless all pass. A sum equal to one already installed changes nothing (a second start-stage
/// publication, two tests installing the same fixture); the same (plane, name) with different
/// content is refused, so a declaration never changes under a running limit.
pub fn install_unit_sums(sums: Vec<UnitSum>) -> Result<(), SumFault> {
    // One installer at a time: the list is read, extended and published as one step, so two
    // installations racing (two start stages, two tests in one process) never lose a sum.
    let _installing = INSTALLING
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let installed = declared_sums();
    let mut list = std::borrow::Cow::Borrowed(installed);
    for sum in sums {
        judge(&sum)?;
        match list
            .iter()
            .find(|have| have.plane == sum.plane && have.name == sum.name)
        {
            Some(have) if *have == sum => continue,
            Some(_) => return Err(SumFault::Repeated),
            None => {}
        }
        if list.iter().filter(|have| have.plane == sum.plane).count() >= MAX_SUMS_PER_PLANE {
            return Err(SumFault::TooMany);
        }
        list.to_mut().push(sum);
    }
    if let std::borrow::Cow::Owned(list) = list {
        publish(list.leak());
    }
    Ok(())
}

/// The most distinct unit names a process keeps ([`intern_unit_name`]): far above what any
/// configuration writes, and a bound on what a hostile one can make the process keep.
const MAX_INTERNED_NAMES: usize = 4096;

/// The names [`intern_unit_name`] has kept, each leaked once.
static INTERNED: std::sync::Mutex<Vec<&'static str>> = std::sync::Mutex::new(Vec::new());

/// Whether `name` is a unit name as the unit grammar writes it: a unit is a class or a sum, and a
/// sum's grammar is within a class's, `[a-z0-9_.:]{1,64}`. The ONE statement of that grammar:
/// [`intern_unit_name`], the fleet cap ledger's cap-list check (`persistence::fleet_caps`) and the
/// plane list's fold over every plane's billable classes (`off_path::plane_registry`) call it.
#[must_use]
pub fn is_unit_name(name: &str) -> bool {
    (1..=64).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_.:".contains(&b))
}

/// The process-lifetime text of a unit's name as a configuration wrote it, so a parsed limit, budget or rate
/// carries the name as a plain `&'static str` whether or not a plane has declared it yet (the
/// limit grammar is read before the planes a configuration admits are known; validation then
/// refuses a name no admitted plane declares, `governance::units::unit_name`). The same text is
/// kept once however often it is read. `None`: `name` is not a class or sum name, or the
/// process already keeps [`MAX_INTERNED_NAMES`] distinct names.
#[must_use]
pub fn intern_unit_name(name: &str) -> Option<&'static str> {
    if !is_unit_name(name) {
        return None;
    }
    if let Some(declared) = crate::governance::units::unit_name(name) {
        return Some(declared);
    }
    let mut kept = INTERNED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(have) = kept.iter().copied().find(|have| *have == name) {
        return Some(have);
    }
    if kept.len() >= MAX_INTERNED_NAMES {
        return None;
    }
    let leaked: &'static str = Box::leak(Box::<str>::from(name));
    kept.push(leaked);
    Some(leaked)
}

/// One earlier name of a class, as its plane declared it (`D_LEGACY_CLASS`): a stored column, a
/// rate-card field or an API member of an earlier release, and the class it is now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyName {
    /// The earlier name.
    pub word: Box<str>,
    /// The declaring plane's class.
    pub class: Box<str>,
}

/// The installed earlier names, replaced whole and leaked like the sums.
static LEGACY: std::sync::RwLock<&'static [LegacyName]> = std::sync::RwLock::new(&[]);

/// Install the earlier names the one legacy-declaring plane stated. Names already installed with
/// the same class change nothing; a word installed for another class is refused (`Err` names the
/// word), so a stored column never changes meaning under a running process.
pub fn install_legacy_names(names: Vec<LegacyName>) -> Result<(), Box<str>> {
    let mut lock = LEGACY
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut list = std::borrow::Cow::Borrowed(*lock);
    for name in names {
        match list.iter().find(|have| have.word == name.word) {
            Some(have) if have.class == name.class => {}
            Some(_) => return Err(name.word),
            None => list.to_mut().push(name),
        }
    }
    if let std::borrow::Cow::Owned(list) = list {
        *lock = list.leak();
    }
    Ok(())
}

/// The class an earlier name is now, when a plane declared the name.
#[must_use]
pub fn legacy_class(word: &str) -> Option<&'static str> {
    let list: &'static [LegacyName] = *LEGACY
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    list.iter()
        .find(|name| *name.word == *word)
        .map(|name| &*name.class)
}

/// The first of `words` that is an earlier name of `class`: how a reader that must still answer
/// under an earlier release's member names (a stored column set, an API row) finds the member a
/// class's count goes under, holding only the member names, never a class name.
#[must_use]
pub fn legacy_word_of<'w>(class: &str, words: &[&'w str]) -> Option<&'w str> {
    words
        .iter()
        .copied()
        .find(|word| legacy_class(word) == Some(class))
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "b")]
mod installation_tests {
    use super::*;

    // Other tests can install genuinely new declarations between reads. Since both
    // registries are append-only, retry when their lengths show that happened.
    fn check_snapshot<T: 'static>(read: impl Fn() -> &'static [T], repeat: impl Fn()) {
        loop {
            let before = read();
            repeat();
            let after = read();
            if before.len() == after.len() {
                assert!(std::ptr::eq(before, after));
                return;
            }
        }
    }

    #[test]
    fn duplicate_declarations_reuse_the_published_snapshots() {
        let unit = UnitSum {
            plane: "snapshot-fixture".into(),
            name: "snapshot_sum".into(),
            fallback: false,
            classes: vec!["widgets".into()].into_boxed_slice(),
        };
        let legacy = LegacyName {
            word: "snapshot_old_widgets".into(),
            class: "widgets".into(),
        };
        let sums = || install_unit_sums(vec![unit.clone()]).unwrap();
        let names = || install_legacy_names(vec![legacy.clone()]).unwrap();
        sums();
        names();
        check_snapshot(declared_sums, sums);
        check_snapshot(|| *LEGACY.read().unwrap(), names);
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "b")]
mod limit_bounds {
    use super::*;

    #[test]
    fn max_interned_names_admits_n_and_refuses_n_plus_one() {
        assert_eq!(MAX_INTERNED_NAMES, 4096);
        let kept = INTERNED
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len();
        // Distinct names up to exactly 4096 are kept...
        for n in 0..MAX_INTERNED_NAMES - kept {
            let name = format!("limit_probe_{n}");
            assert!(
                intern_unit_name(&name).is_some(),
                "name {} of 4096",
                kept + n + 1
            );
        }
        assert_eq!(
            INTERNED
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .len(),
            4096
        );
        // ...the 4097th distinct one is refused, and a kept one is still answered.
        assert!(intern_unit_name("limit_probe_over_the_bound").is_none());
        if kept < MAX_INTERNED_NAMES {
            assert!(intern_unit_name("limit_probe_0").is_some());
        }
    }
}
