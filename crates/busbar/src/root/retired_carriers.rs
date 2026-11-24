// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE RETIRED PLUGINS (owner decision 16): plugins whose work the engine took over, so the distribution no longer
//! ships them.
//!
//! Which plugins are retired, under which spellings, and what serves instead is a fact the distribution states in
//! packaging (`[package.metadata.busbar.retired-plugins]` and `retired-plugins-notice`, generated into
//! `RETIRED_PLUGINS` by `src/linked_gen.rs`), as it states which image carries each carrier: this module names no
//! plugin. A deployment may still NAME a retired plugin: an image of it left in the plugins directory is the one
//! place where naming it would otherwise act (an entry of a publisher's `plugins:` scope and an
//! `insecure_transport` acceptance keyed by its instance are lookups that simply never match). The rule is the
//! whole of this module: THE NAME IS ACCEPTED AND IGNORED, with one notice per retired plugin per boot
//! (`min3_boot::admit_dropped_images`). It is never a refusal (old settings are migrated, never refused), and it
//! is never an instance: nothing is admitted, opened or dealt settings.
//!
//! No plugin name is read anywhere in the root to decide behaviour (ABI-MIN3-INTERFACE §15.8); a retired plugin is
//! named in packaging because it names something that no longer exists, which no image can state about itself.

/// One row of the distribution's retired table.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct RetiredPlugin {
    /// The repository name, as the notice and the migration note spell it.
    pub(crate) identity: &'static str,
    /// Every other spelling a deployment can hold for it (the module word, the kind-qualified word, the
    /// dropped-in library's crate name), compared after [`canonical`].
    pub(crate) names: &'static [&'static str],
    /// What serves instead: the notice's words after "accepted and ignored: ".
    pub(crate) serves: &'static str,
}

/// A retired plugin a name was found to name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Retired(&'static RetiredPlugin);

/// `name` as the table spells names: a library file's `lib` prefix and its extension dropped, `_` read as `-`,
/// ASCII case folded. A path is not a name: only its last component is read.
fn canonical(name: &str) -> String {
    let leaf = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let stem = match leaf.rsplit_once('.') {
        Some((stem, ext))
            if ["so", "dylib", "dll"]
                .iter()
                .any(|s| ext.eq_ignore_ascii_case(s)) =>
        {
            if stem
                .get(..3)
                .is_some_and(|prefix| prefix.eq_ignore_ascii_case("lib"))
            {
                &stem[3..]
            } else {
                stem
            }
        }
        _ => leaf,
    };
    stem.chars()
        .map(|c| {
            if c == '_' {
                '-'
            } else {
                c.to_ascii_lowercase()
            }
        })
        .collect()
}

/// The retired plugin `name` names in this distribution's table, in any of its spellings; `None` for every other
/// name.
pub(crate) fn retired(name: &str) -> Option<Retired> {
    retired_in(crate::RETIRED_PLUGINS, name)
}

/// The retired plugin `name` names in `table`, in any of its spellings.
fn retired_in(table: &'static [RetiredPlugin], name: &str) -> Option<Retired> {
    let name = canonical(name);
    table
        .iter()
        .find(|row| {
            canonical(row.identity) == name || row.names.iter().any(|n| canonical(n) == name)
        })
        .map(Retired)
}

impl Retired {
    /// The repository name, as the notice and the migration note spell it.
    pub(crate) fn plugin(self) -> &'static str {
        self.0.identity
    }

    /// The one notice for this plugin: where it was named, that it is ignored, and what serves instead.
    pub(crate) fn notice(self, place: &str) -> String {
        format!(
            "`{}` ({place}) is accepted and ignored: {}. Remove it at your convenience.",
            self.plugin(),
            self.0.serves
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    static TABLE: &[RetiredPlugin] = &[
        RetiredPlugin {
            identity: "busbar-transport-old",
            names: &["old", "transport-old", "busbar-transport-old-plugin"],
            serves: "since 1.6.0 the engine itself does what it did; nothing changes",
        },
        RetiredPlugin {
            identity: "busbar-store-gone",
            names: &["gone"],
            serves: "since 1.6.0 the engine itself keeps this; nothing changes",
        },
    ];

    #[test]
    fn every_spelling_of_a_retired_plugin_is_recognised() {
        for name in [
            "old",
            "transport-old",
            "busbar-transport-old",
            "busbar_transport_old",
            "busbar-transport-old-plugin",
            "libbusbar_transport_old_plugin.so",
            "/opt/busbar/plugins/libbusbar_transport_old_plugin.so",
            "busbar_transport_old_plugin.dll",
            "Busbar-Transport-OLD",
            "LIBBusbar_Transport_OLD_Plugin.DLL",
        ] {
            assert_eq!(
                retired_in(TABLE, name).map(Retired::plugin),
                Some("busbar-transport-old"),
                "{name}"
            );
        }
        for name in ["gone", "busbar-store-gone", "libbusbar_store_gone.dylib"] {
            assert_eq!(
                retired_in(TABLE, name).map(Retired::plugin),
                Some("busbar-store-gone"),
                "{name}"
            );
        }
    }

    #[test]
    fn no_living_plugin_and_no_near_miss_is_retired() {
        for name in [
            "",
            "busbar-transport-http",
            "busbar-transport-old2",
            "busbar-transport-olds",
            "old-proxy",
            "my-old",
            "busbar-transport",
            // `lib` is a library file's prefix, not a name's: a plugin called `libold` is its own plugin.
            "libold",
            "libgone",
        ] {
            assert_eq!(retired_in(TABLE, name), None, "{name}");
        }
        assert_eq!(retired_in(&[], "old"), None);
    }

    #[test]
    fn the_notice_never_refuses_and_names_what_serves_instead() {
        for row in TABLE {
            let notice = Retired(row).notice("x");
            assert!(notice.contains("accepted and ignored"), "{notice}");
            assert!(notice.contains(row.serves), "{notice}");
            assert!(
                notice.starts_with(&format!("`{}` (x)", row.identity)),
                "{notice}"
            );
            for word in ["refus", "error", "fail", "must"] {
                assert!(!notice.contains(word), "{word}: {notice}");
            }
        }
    }
}
