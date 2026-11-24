// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The config stamp and the one upgrade line (MIGRATE-ON-BOOT r42 §2, §3, §A2).
//!
//! config.yaml carries `config_version: N` as its first key; a file without it is 1.5.x (0). The
//! gateway reads this one field on every boot; only an unstamped file reaches the migration
//! (`busbar-migrate`), which writes the stamp. [`UPGRADE_FIRST`] is appended to a refusal of an
//! unstamped config, by the migration and by the loader's unknown-module refusal alike; this is its
//! only copy.
//!
//! The release table (MIGRATION FRAMEWORK M2.1, M7): [`RELEASES`] maps each release that first
//! wrote a format onto its formats, and [`OLDEST_FORMAT`] is the floor of this busbar's window. A
//! format is a number, never a release: the table serves texts, the backup name, the corpus
//! directories and the window ([`window`]), and no behaviour branches on a release name.

use crate::yaml::{self, ValueExt};

/// The config format this busbar reads and writes.
///
/// THE FORMAT RULE: bump it when a document the previous format accepted would be refused or would
/// mean something else: a rename, a move, a removal, a type change, a changed default (config is
/// literal: the step writes the old value where the operator relied on it, or reports it). A new
/// optional key does not bump it. A bump adds the step from the previous format
/// (`busbar-migrate`'s `STEPS`), the row of the release that first writes it to [`RELEASES`], and
/// its pinned grammar `crates/busbar-migrate/formats/<N>/`; the `release_table` test is red on any
/// difference between the live grammar and the pin of this format. A release with no shape change
/// keeps the format, so it needs no step.
pub const CONFIG_FORMAT: u64 = 1;

/// The oldest config format this busbar upgrades from: the floor of its window (M7). Only the
/// owner raises it, at a minor release, by decision; until then every format since 1.5.5 upgrades.
/// A start below it is refused UNSUPPORTED with the route [`window`] computes from [`RELEASES`].
pub const OLDEST_FORMAT: u64 = 0;

/// One row of the release table: a release that first wrote a format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Release {
    /// The release's name: for texts, the backup name and the corpus directories only.
    pub release: &'static str,
    /// The config format it first wrote (`config_version`; 0 = unstamped).
    pub config: u64,
    /// The record format it writes (the kernel manifest's format; 0 = the 1.5.x records).
    pub records: u64,
    /// The oldest config format it upgrades from (its own floor), so a route names only a release
    /// that really reads where the route stands.
    pub oldest: u64,
}

/// Every release that first wrote a format, in format order: each format once, the last row this
/// busbar's [`CONFIG_FORMAT`].
pub const RELEASES: &[Release] = &[
    Release {
        release: "1.5.5",
        config: 0,
        records: 0,
        oldest: 0,
    },
    Release {
        release: "1.6.0",
        config: 1,
        // 3: THE MONEY SWITCH (busbar-migrate `RECORD_FORMAT`; a pre-switch build refuses it).
        records: 3,
        oldest: 0,
    },
];

/// A release table and its window: the shipped one is [`TABLE`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Table {
    /// Its rows, as [`RELEASES`].
    pub releases: &'static [Release],
    /// Its floor, as [`OLDEST_FORMAT`].
    pub oldest: u64,
    /// The format it writes, as [`CONFIG_FORMAT`].
    pub current: u64,
}

/// This busbar's release table.
pub const TABLE: Table = Table {
    releases: RELEASES,
    oldest: OLDEST_FORMAT,
    current: CONFIG_FORMAT,
};

/// Where a start format stands against a window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Window {
    /// The format this busbar writes: nothing to upgrade.
    Current,
    /// Inside the window: the chain runs from it.
    Upgrade,
    /// Below the floor: the text of the UNSUPPORTED refusal, with the route.
    Unsupported(String),
    /// Above the format this busbar writes: NEWER.
    Newer,
}

impl Table {
    /// The row of the release that first wrote `format`.
    #[must_use]
    pub fn first_written(&self, format: u64) -> Option<&'static Release> {
        self.releases.iter().find(|row| row.config == format)
    }

    /// Where `found` stands.
    #[must_use]
    pub fn window(&self, found: u64) -> Window {
        if found > self.current {
            Window::Newer
        } else if found == self.current {
            Window::Current
        } else if found >= self.oldest {
            Window::Upgrade
        } else {
            Window::Unsupported(self.unsupported(found))
        }
    }

    /// The releases that carry `found` into the window, in the order to install them: at each
    /// stage the newest release that still reads it. `None` when no release in the table does;
    /// empty when `found` is already inside.
    #[must_use]
    pub fn route(&self, found: u64) -> Option<Vec<&'static Release>> {
        let mut route = Vec::new();
        let mut at = found;
        while at < self.oldest {
            let bridge = self
                .releases
                .iter()
                .rev()
                .find(|row| row.oldest <= at && row.config > at)?;
            route.push(bridge);
            at = bridge.config;
        }
        Some(route)
    }

    /// The UNSUPPORTED text for `found` below the floor (M7): the formats by the release that
    /// introduced each, the route, and that nothing was written.
    fn unsupported(&self, found: u64) -> String {
        let named = |format: u64| match self.first_written(format) {
            Some(row) => format!("format {format} (Busbar {})", row.release),
            None => format!("format {format}"),
        };
        let mut text = format!(
            "this config is {}. This Busbar upgrades from {} or later. ",
            named(found),
            named(self.oldest)
        );
        match self.route(found) {
            Some(route) => {
                let mut install = "Install";
                for bridge in route {
                    text.push_str(install);
                    text.push_str(" Busbar ");
                    text.push_str(bridge.release);
                    text.push_str(", start it once so it upgrades the config and the store, then ");
                    install = "install";
                }
                text.push_str(install);
                text.push_str(" this release. Nothing was written.");
            }
            None => text.push_str(
                "No release in this Busbar's release table reads it. Nothing was written.",
            ),
        }
        text
    }
}

/// The row of the release that first wrote `format`, in this busbar's table.
#[must_use]
pub fn first_written(format: u64) -> Option<&'static Release> {
    TABLE.first_written(format)
}

/// Where a config of format `found` stands against this busbar's window.
#[must_use]
pub fn window(found: u64) -> Window {
    TABLE.window(found)
}

/// The suffix of the copy of config.yaml an upgrade keeps beside it, named for its start: the
/// unstamped start by the release that first wrote format 0 (`.1.5.5`); a stamped start `.v<N>`,
/// since any release of that format may have written it, so a release name would be a guess.
#[must_use]
pub fn backup_suffix(start: u64) -> String {
    match first_written(start) {
        Some(row) if start == 0 => format!(".{}", row.release),
        _ => format!(".v{start}"),
    }
}
/// The stamp: config.yaml's first key.
pub const STAMP_KEY: &str = "config_version";
/// Set on the image the gateway re-executes after the upgrade wrote the stamp; that image must
/// find it (no loop).
pub const MIGRATED_ENV: &str = "BUSBAR_MIGRATED";

/// What an operator does with a config older than the one release 1.6.0 upgrades from.
///
/// The window rule's first instance (M7): within format 0 only the shape the table's first release
/// ([`RELEASES`]`[0]`) ran is upgraded, and an older one is refused with the route to that release.
/// Its words are kept as 1.5.5-era operators know them.
pub const UPGRADE_FIRST: &str =
    "this config predates 1.6.0; if it is older than 1.5.5, upgrade to \
     1.5.5 first, and back up every store before you do: 1.5.5 deletes some pre-1.5.0 store data \
     when it opens it (docs/migration-1.6, Before you start)";

/// Set once by the gateway's seam when this boot's config.yaml is unstamped: the one-time upgrade
/// boot. Read by [`unstamped`].
static UNSTAMPED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The seam marks this boot as the one-time upgrade of an unstamped config.yaml (§3 step 1).
pub fn mark_unstamped() {
    UNSTAMPED.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// Whether the seam marked this boot as the one-time upgrade of an unstamped config.yaml
/// ([`mark_unstamped`]): the boot reads the planned document, held in memory until step 5 writes
/// it.
#[must_use]
pub fn unstamped() -> bool {
    UNSTAMPED.load(std::sync::atomic::Ordering::Relaxed)
}

/// An unknown-module refusal as this boot reads it (§A2): on the upgrade boot of an unstamped
/// config, `text` followed by [`UPGRADE_FIRST`], since a 1.5.5 `module:` value resolves only by the
/// loader's generic name match and a name no installed plugin answers may predate 1.5.5; on every
/// other boot, `text` as it is.
#[must_use]
pub fn unknown_module(text: String) -> String {
    unknown_module_on(text, unstamped())
}

/// [`unknown_module`] for a boot whose config is `unstamped` or not.
#[must_use]
pub fn unknown_module_on(text: String, unstamped: bool) -> String {
    if unstamped {
        format!("{text}\n{UPGRADE_FIRST}")
    } else {
        text
    }
}

/// The one field: `config_version`, absent = 0. A document that is not a mapping is unstamped (the
/// strict parse refuses it in its own words).
///
/// # Errors
/// The text when the document is not YAML or the key does not hold a whole number.
pub fn config_version(text: &str) -> Result<u64, String> {
    let document: yaml::Value =
        yaml::from_str(text).map_err(|error| format!("config.yaml is not valid YAML: {error}"))?;
    if !document.is_mapping() {
        return Ok(0);
    }
    match document.get(STAMP_KEY) {
        None => Ok(0),
        Some(value) => value.as_u64().ok_or_else(|| {
            format!(
                "`{STAMP_KEY}` must be a whole number; this busbar writes `{STAMP_KEY}: \
                 {CONFIG_FORMAT}`"
            )
        }),
    }
}

#[cfg(test)]
#[path = "tests/upgrade_tests.rs"]
mod tests;
