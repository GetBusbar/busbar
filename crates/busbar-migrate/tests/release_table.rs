// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! MIGRATION FRAMEWORK M1, M2.1, M7 (MG-2): the release table beside `CONFIG_FORMAT`, the support
//! window it computes, and the pinned grammar of the current config format.
//!
//! The pin (`formats/<CONFIG_FORMAT>/grammar.txt`) is GENERATED, never kept by hand: it is the key
//! grammar core's own derived reader states, walked from `busbar_kernel::config::DeployCfg::deserialize`
//! (the reader the strict parse runs) by a probing deserializer that asks each step of a path for
//! its shape: a struct names its fields and whether it refuses unknown keys, an enum names its
//! words, a map and a list name their entry, a scalar names its kind. Regenerate it with
//! `BLESS_FORMAT_PIN=1 cargo test -p busbar-migrate --test release_table`, review the diff, and
//! commit it with the change; a removal, rename, move, type change or changed default instead
//! needs a step and a new format (the format rule on `CONFIG_FORMAT`).

use std::fmt;

use busbar_contract::upgrade::{
    self, Release, Table, Window, CONFIG_FORMAT, OLDEST_FORMAT, RELEASES, UPGRADE_FIRST,
};
use serde::de::{self, DeserializeSeed, IntoDeserializer, Visitor};

/// The shipped table, row for row.
#[test]
fn release_table_is_strictly_increasing_and_ends_at_config_format() {
    assert_eq!(
        RELEASES,
        &[
            Release {
                release: "1.5.5",
                config: 0,
                records: 0,
                oldest: 0,
            },
            Release {
                release: "1.6.0",
                config: 1,
                records: 1,
                oldest: 0,
            },
        ]
    );
    let first = RELEASES.first().expect("the table has rows");
    assert_eq!(first.config, 0, "the table starts at the unstamped format");
    for pair in RELEASES.windows(2) {
        let (before, after) = (&pair[0], &pair[1]);
        assert_eq!(
            after.config,
            before.config + 1,
            "each format is first written by exactly one release, in order: {pair:?}"
        );
        assert!(after.records >= before.records, "{pair:?}");
        assert!(
            after.oldest >= before.oldest,
            "a floor only rises: {pair:?}"
        );
        assert_ne!(after.release, before.release, "{pair:?}");
    }
    for row in RELEASES {
        assert!(row.oldest <= row.config, "{row:?}");
        assert_eq!(upgrade::first_written(row.config), Some(row));
    }
    let last = RELEASES.last().expect("the table has rows");
    assert_eq!(last.config, CONFIG_FORMAT);
    assert_eq!(
        last.records,
        u64::from(busbar_migrate::records::evolve::RECORD_FORMAT)
    );
    const {
        assert!(CONFIG_FORMAT.checked_sub(OLDEST_FORMAT).is_some());
    }
    assert!(
        OLDEST_FORMAT.checked_sub(last.oldest).is_some(),
        "a floor only rises"
    );
    assert_eq!(upgrade::TABLE.releases, RELEASES);
    assert_eq!(upgrade::TABLE.oldest, OLDEST_FORMAT);
    assert_eq!(upgrade::TABLE.current, CONFIG_FORMAT);
    // The backup is named for its start from the table: the unstamped start keeps its 1.5.5 name.
    assert_eq!(upgrade::backup_suffix(0), busbar_migrate::BACKUP_SUFFIX);
    assert_eq!(upgrade::backup_suffix(1), ".v1");
}

/// A test table whose floor has risen past two formats: 1.5.5 and 1.6.0 files reach it only by
/// way of older releases.
const RISEN: Table = Table {
    releases: &[
        Release {
            release: "1.5.5",
            config: 0,
            records: 0,
            oldest: 0,
        },
        Release {
            release: "1.6.0",
            config: 1,
            records: 1,
            oldest: 0,
        },
        Release {
            release: "1.7.0",
            config: 2,
            records: 1,
            oldest: 0,
        },
        Release {
            release: "1.8.0",
            config: 3,
            records: 2,
            oldest: 1,
        },
        Release {
            release: "1.9.0",
            config: 4,
            records: 2,
            oldest: 3,
        },
    ],
    oldest: 3,
    current: 4,
};

/// The test table of the floor refusal: floor 1, current 3.
const FLOOR_ONE: Table = Table {
    releases: &[
        Release {
            release: "1.5.5",
            config: 0,
            records: 0,
            oldest: 0,
        },
        Release {
            release: "1.6.0",
            config: 1,
            records: 1,
            oldest: 0,
        },
        Release {
            release: "1.7.0",
            config: 2,
            records: 1,
            oldest: 0,
        },
        Release {
            release: "1.8.0",
            config: 3,
            records: 2,
            oldest: 1,
        },
    ],
    oldest: 1,
    current: 3,
};

/// Every format a release in the table wrote either upgrades here or has a route of named
/// releases that reaches the window; each bridge really reads where the route stands.
#[test]
fn release_table_gives_every_shipped_format_a_route_to_current() {
    for table in [&upgrade::TABLE, &RISEN, &FLOOR_ONE] {
        for row in table.releases {
            let found = row.config;
            let window = table.window(found);
            if found == table.current {
                assert_eq!(window, Window::Current, "{row:?}");
            } else if found >= table.oldest {
                assert_eq!(window, Window::Upgrade, "{row:?}");
            } else {
                let Window::Unsupported(text) = window else {
                    panic!("{row:?} is below the floor: {window:?}");
                };
                let route = table
                    .route(found)
                    .unwrap_or_else(|| panic!("format {found} has no route: {text}"));
                assert!(!route.is_empty(), "{row:?}");
                let mut at = found;
                for bridge in &route {
                    assert!(
                        bridge.oldest <= at && at < bridge.config,
                        "{bridge:?} at {at}"
                    );
                    assert!(
                        text.contains(&format!("Install Busbar {}", bridge.release))
                            || text.contains(&format!("install Busbar {}", bridge.release))
                    );
                    at = bridge.config;
                }
                assert!(
                    at >= table.oldest,
                    "the route ends in the window: {route:?}"
                );
                assert!(text.ends_with("Nothing was written."), "{text}");
            }
        }
        assert_eq!(table.window(table.current + 1), Window::Newer);
    }
    // Two hops: 1.7.0 is the newest release that reads format 0, 1.8.0 the newest that reads 2.
    let names: Vec<&str> = RISEN.route(0).unwrap().iter().map(|r| r.release).collect();
    assert_eq!(names, ["1.7.0", "1.8.0"]);
    // The live window: everything since 1.5.5 upgrades; a newer stamp is NEWER, naming the copy
    // the newer busbar kept of the file this one wrote.
    assert_eq!(upgrade::window(0), Window::Upgrade);
    assert_eq!(upgrade::window(CONFIG_FORMAT), Window::Current);
    assert_eq!(upgrade::window(CONFIG_FORMAT + 1), Window::Newer);
    let newer = busbar_migrate::Refusal::Newer {
        found: CONFIG_FORMAT + 1,
    }
    .to_string();
    assert!(newer.starts_with("NEWER: "), "{newer}");
    assert!(
        newer.contains(&format!(
            "config.yaml{}",
            upgrade::backup_suffix(CONFIG_FORMAT)
        )),
        "{newer}"
    );
}

/// Below the floor: UNSUPPORTED, naming the newest release that still reads the start, the
/// three moves, and that nothing was written. The pre-1.5.5 refusal is the rule's first instance:
/// its words send the operator to the table's first release.
#[test]
fn release_table_refusal_below_the_floor_names_the_bridge_release() {
    let Window::Unsupported(text) = FLOOR_ONE.window(0) else {
        panic!("format 0 is below floor 1");
    };
    assert_eq!(
        text,
        "this config is format 0 (Busbar 1.5.5). This Busbar upgrades from format 1 (Busbar \
         1.6.0) or later. Install Busbar 1.7.0, start it once so it upgrades the config and the \
         store, then install this release. Nothing was written."
    );
    let refused = busbar_migrate::Refusal::Unsupported(text).to_string();
    assert!(
        refused.starts_with("UNSUPPORTED: this config is format 0 (Busbar 1.5.5)."),
        "{refused}"
    );
    assert_eq!(FLOOR_ONE.window(1), Window::Upgrade);
    assert_eq!(FLOOR_ONE.window(2), Window::Upgrade);
    assert_eq!(FLOOR_ONE.window(3), Window::Current);
    assert_eq!(FLOOR_ONE.window(4), Window::Newer);
    let Window::Unsupported(two_hops) = RISEN.window(0) else {
        panic!("format 0 is below floor 3");
    };
    assert_eq!(
        two_hops,
        "this config is format 0 (Busbar 1.5.5). This Busbar upgrades from format 3 (Busbar \
         1.8.0) or later. Install Busbar 1.7.0, start it once so it upgrades the config and the \
         store, then install Busbar 1.8.0, start it once so it upgrades the config and the \
         store, then install this release. Nothing was written."
    );
    let first = RELEASES[0].release;
    assert!(
        UPGRADE_FIRST.contains(&format!("upgrade to {first} first")),
        "{UPGRADE_FIRST}"
    );
    let introduced = upgrade::first_written(1).unwrap().release;
    assert!(
        UPGRADE_FIRST.contains(&format!("predates {introduced}")),
        "{UPGRADE_FIRST}"
    );
}

/// The live grammar of the current format equals its pin. Format 1 is not frozen until the
/// 1.6.0 tag: until then the pin is regenerated freely (BLESS_FORMAT_PIN=1) in the commit that
/// changes the grammar.
#[test]
fn release_table_grammar_equals_its_pin_regenerated_freely_until_the_1_6_0_tag() {
    let live = grammar();
    let top: Vec<&str> = live
        .lines()
        .filter(|line| !line.starts_with('#'))
        .filter_map(|line| line.split_once(": ").map(|(path, _)| path))
        .filter(|path| !path.contains(['.', '[', '(']) && *path != ROOT)
        .collect();
    assert_eq!(
        top,
        busbar_kernel::config::document_keys(),
        "the walk's top level is the kernel's own statement of config.yaml's keys"
    );
    let pin = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("formats")
        .join(CONFIG_FORMAT.to_string())
        .join("grammar.txt");
    if std::env::var_os("BLESS_FORMAT_PIN").is_some() {
        std::fs::create_dir_all(pin.parent().unwrap()).unwrap();
        std::fs::write(&pin, &live).unwrap_or_else(|e| panic!("bless {}: {e}", pin.display()));
        panic!(
            "{} regenerated from the live grammar; review the diff, unset BLESS_FORMAT_PIN and \
             re-run to verify",
            pin.display()
        );
    }
    let pinned = std::fs::read_to_string(&pin).unwrap_or_default();
    if pinned != live {
        let only = |a: &str, b: &str| -> Vec<String> {
            let b: std::collections::BTreeSet<&str> = b.lines().collect();
            a.lines()
                .filter(|line| !b.contains(line))
                .map(str::to_owned)
                .collect()
        };
        panic!(
            "the config grammar of format {CONFIG_FORMAT} differs from {}.\n\
             If the change only adds an optional key, regenerate the pin with BLESS_FORMAT_PIN=1 \
             and commit it with the change; a removal, rename, move, type change or changed \
             default needs a step and a new format instead.\n\
             --- only in the pin ---\n{}\n--- only in the live grammar ---\n{}\n\
             --- live grammar ---\n{live}--- end ---",
            pin.display(),
            only(&pinned, &live).join("\n"),
            only(&live, &pinned).join("\n"),
        );
    }
}

/// The root's name in the pin.
const ROOT: &str = "config.yaml";
/// The key a probe feeds a map, and the one it feeds a struct to learn whether unknown keys are
/// refused.
const SAMPLE_KEY: &str = "example";
const UNKNOWN_KEY: &str = "busbar_grammar_probe_unknown_key";
/// The deepest path the walk follows (a recursive type stops here, named).
const DEPTH: usize = 24;

/// The pin's text: a generated header, then one line per path, depth first in field order.
fn grammar() -> String {
    let mut lines = Vec::new();
    walk(&mut Vec::new(), &mut lines);
    let mut text = format!(
        "# Core's config.yaml key grammar, format {CONFIG_FORMAT}, as the strict parse's derived \
         reader states it.\n# GENERATED by crates/busbar-migrate/tests/release_table.rs \
         (BLESS_FORMAT_PIN=1); never edit by hand.\n# `*` is each key of a map, `[]` each item \
         of a list, `(word)` the body of an enum word.\n"
    );
    for line in lines {
        text.push_str(&line);
        text.push('\n');
    }
    text
}

fn walk(path: &mut Vec<Step>, out: &mut Vec<String>) {
    let at = render(path);
    if path.len() > DEPTH {
        out.push(format!("{at}: deeper than {DEPTH}"));
        return;
    }
    match probe(path) {
        Found::Struct(fields) => {
            path.push(Step::Unknown);
            let unknown = match probe(path) {
                Found::Unknown => "closed",
                Found::Leaf("ignored") => "open",
                _ => "unknown keys opaque",
            };
            path.pop();
            out.push(format!("{at}: struct, {unknown}"));
            for &field in fields {
                path.push(Step::Key(field));
                walk(path, out);
                path.pop();
            }
        }
        Found::Map => {
            out.push(format!("{at}: map"));
            path.push(Step::AnyKey);
            walk(path, out);
            path.pop();
        }
        Found::Seq => {
            out.push(format!("{at}: list"));
            path.push(Step::Item);
            walk(path, out);
            path.pop();
        }
        Found::Enum(words) => {
            out.push(format!("{at}: one of {}", words.join(" | ")));
            for &word in words {
                path.push(Step::Variant(word));
                walk(path, out);
                path.pop();
            }
        }
        // A word with no body: named on its enum's line.
        Found::Unit => {}
        Found::Leaf(kind) => out.push(format!("{at}: {kind}")),
        Found::Unknown | Found::Other => out.push(format!("{at}: opaque")),
    }
}

fn render(path: &[Step]) -> String {
    let mut text = String::new();
    for step in path {
        match step {
            Step::Key(key) => {
                if !text.is_empty() {
                    text.push('.');
                }
                text.push_str(key);
            }
            Step::AnyKey => text.push_str(if text.is_empty() { "*" } else { ".*" }),
            Step::Item => text.push_str("[]"),
            Step::Variant(word) => {
                text.push('(');
                text.push_str(word);
                text.push(')');
            }
            Step::Unknown => text.push_str(".?"),
        }
    }
    if text.is_empty() {
        ROOT.to_owned()
    } else {
        text
    }
}

/// What core's reader does at the end of `path`.
fn probe(path: &[Step]) -> Found {
    match busbar_kernel::config::DeployCfg::deserialize(Probe { path, at: 0 }) {
        Ok(_) => Found::Other,
        Err(found) => found,
    }
}

/// One step of a probed path.
#[derive(Debug, Clone, Copy)]
enum Step {
    Key(&'static str),
    AnyKey,
    Item,
    Variant(&'static str),
    Unknown,
}

/// What a probe found where its path ends. It is the probe's error, so the reader stops there.
#[derive(Debug)]
enum Found {
    Struct(&'static [&'static str]),
    Map,
    Seq,
    Enum(&'static [&'static str]),
    Unit,
    Leaf(&'static str),
    Unknown,
    Other,
}

impl fmt::Display for Found {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for Found {}

impl de::Error for Found {
    fn custom<T: fmt::Display>(_: T) -> Self {
        Self::Other
    }
    fn unknown_field(_: &str, _: &'static [&'static str]) -> Self {
        Self::Unknown
    }
}

/// The deserializer at one step of a path: at the end it reports the shape asked for; before it,
/// it feeds the reader the one entry the next step names.
#[derive(Clone, Copy)]
struct Probe<'p> {
    path: &'p [Step],
    at: usize,
}

impl<'p> Probe<'p> {
    fn step(self) -> Option<Step> {
        self.path.get(self.at).copied()
    }
    fn next(self) -> Self {
        Probe {
            path: self.path,
            at: self.at + 1,
        }
    }
}

macro_rules! leaves {
    ($($method:ident => $kind:literal),* $(,)?) => {
        $(
            fn $method<V: Visitor<'de>>(self, _: V) -> Result<V::Value, Found> {
                Err(Found::Leaf($kind))
            }
        )*
    };
}

impl<'de> de::Deserializer<'de> for Probe<'_> {
    type Error = Found;

    leaves! {
        deserialize_any => "any",
        deserialize_bool => "bool",
        deserialize_i8 => "integer",
        deserialize_i16 => "integer",
        deserialize_i32 => "integer",
        deserialize_i64 => "integer",
        deserialize_i128 => "integer",
        deserialize_u8 => "integer",
        deserialize_u16 => "integer",
        deserialize_u32 => "integer",
        deserialize_u64 => "integer",
        deserialize_u128 => "integer",
        deserialize_f32 => "number",
        deserialize_f64 => "number",
        deserialize_char => "string",
        deserialize_str => "string",
        deserialize_string => "string",
        deserialize_bytes => "bytes",
        deserialize_byte_buf => "bytes",
        deserialize_unit => "unit",
        deserialize_identifier => "string",
        deserialize_ignored_any => "ignored",
    }

    fn deserialize_option<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Found> {
        visitor.visit_some(self)
    }

    fn deserialize_unit_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        _: V,
    ) -> Result<V::Value, Found> {
        Err(Found::Leaf("unit"))
    }

    fn deserialize_newtype_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        visitor: V,
    ) -> Result<V::Value, Found> {
        visitor.visit_newtype_struct(self)
    }

    fn deserialize_seq<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Found> {
        match self.step() {
            None => Err(Found::Seq),
            Some(Step::Item) => visitor.visit_seq(Item(Some(self.next()))),
            Some(_) => Err(Found::Other),
        }
    }

    fn deserialize_tuple<V: Visitor<'de>>(self, _: usize, _: V) -> Result<V::Value, Found> {
        Err(Found::Leaf("tuple"))
    }

    fn deserialize_tuple_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        _: usize,
        _: V,
    ) -> Result<V::Value, Found> {
        Err(Found::Leaf("tuple"))
    }

    fn deserialize_map<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Found> {
        match self.step() {
            None => Err(Found::Map),
            Some(Step::AnyKey) => visitor.visit_map(Entry {
                key: Some(SAMPLE_KEY),
                value: Some(self.next()),
            }),
            Some(_) => Err(Found::Other),
        }
    }

    fn deserialize_struct<V: Visitor<'de>>(
        self,
        _: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Found> {
        let key = match self.step() {
            None => return Err(Found::Struct(fields)),
            Some(Step::Key(key)) => key,
            Some(Step::Unknown) => UNKNOWN_KEY,
            Some(_) => return Err(Found::Other),
        };
        visitor.visit_map(Entry {
            key: Some(key),
            value: Some(self.next()),
        })
    }

    fn deserialize_enum<V: Visitor<'de>>(
        self,
        _: &'static str,
        words: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Found> {
        match self.step() {
            None => Err(Found::Enum(words)),
            Some(Step::Variant(word)) => visitor.visit_enum(Tagged {
                word,
                body: self.next(),
            }),
            Some(_) => Err(Found::Other),
        }
    }
}

/// A mapping of one entry.
struct Entry<'p> {
    key: Option<&'static str>,
    value: Option<Probe<'p>>,
}

impl<'de> de::MapAccess<'de> for Entry<'_> {
    type Error = Found;

    fn next_key_seed<K: DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Found> {
        match self.key.take() {
            Some(key) => {
                let key: de::value::StrDeserializer<'static, Found> = key.into_deserializer();
                seed.deserialize(key).map(Some)
            }
            None => Ok(None),
        }
    }

    fn next_value_seed<S: DeserializeSeed<'de>>(&mut self, seed: S) -> Result<S::Value, Found> {
        match self.value.take() {
            Some(value) => seed.deserialize(value),
            None => Err(Found::Other),
        }
    }
}

/// A list of one item.
struct Item<'p>(Option<Probe<'p>>);

impl<'de> de::SeqAccess<'de> for Item<'_> {
    type Error = Found;

    fn next_element_seed<T: DeserializeSeed<'de>>(
        &mut self,
        seed: T,
    ) -> Result<Option<T::Value>, Found> {
        match self.0.take() {
            Some(item) => seed.deserialize(item).map(Some),
            None => Ok(None),
        }
    }
}

/// One enum word and the probe at its body.
struct Tagged<'p> {
    word: &'static str,
    body: Probe<'p>,
}

impl<'de, 'p> de::EnumAccess<'de> for Tagged<'p> {
    type Error = Found;
    type Variant = Probe<'p>;

    fn variant_seed<V: DeserializeSeed<'de>>(
        self,
        seed: V,
    ) -> Result<(V::Value, Probe<'p>), Found> {
        let word: de::value::StrDeserializer<'static, Found> = self.word.into_deserializer();
        Ok((seed.deserialize(word)?, self.body))
    }
}

impl<'de> de::VariantAccess<'de> for Probe<'_> {
    type Error = Found;

    fn unit_variant(self) -> Result<(), Found> {
        Err(Found::Unit)
    }

    fn newtype_variant_seed<T: DeserializeSeed<'de>>(self, seed: T) -> Result<T::Value, Found> {
        seed.deserialize(self)
    }

    fn tuple_variant<V: Visitor<'de>>(self, _: usize, _: V) -> Result<V::Value, Found> {
        Err(Found::Leaf("tuple"))
    }

    fn struct_variant<V: Visitor<'de>>(
        self,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Found> {
        de::Deserializer::deserialize_struct(self, "", fields, visitor)
    }
}

/// MIG-backup-N (docs/migration-1.6.md "What is kept, and how to go back"): format 0 is the format
/// only 1.5.x wrote, so its kept copy is `config.yaml.1.5.5` whether or not the file carries a
/// literal `config_version: 0`; the guide's table says so, and `.vN` is for N of 1 or more.
#[test]
fn the_guide_names_the_format_zero_copy_as_the_binary_does() {
    let guide = include_str!("../../../docs/migration-1.6.md");
    let row = |copy: &str| {
        let rows: Vec<&str> = guide
            .lines()
            .filter(|line| line.starts_with('|') && line.contains(copy))
            .collect();
        assert_eq!(rows.len(), 1, "one kept-copy row for {copy}: {rows:?}");
        rows[0]
    };
    let zero = row(&format!("`config.yaml{}`", upgrade::backup_suffix(0)));
    assert!(
        zero.contains("unstamped") && zero.contains("`config_version: 0`"),
        "the format 0 row covers both an unstamped file and an explicit stamp 0: {zero}"
    );
    let stamped = row("`config.yaml.vN`");
    assert!(
        stamped.contains("N of 1 or more"),
        "the .vN row starts at format 1: {stamped}"
    );
    assert_eq!(upgrade::backup_suffix(1), ".v1");
}
