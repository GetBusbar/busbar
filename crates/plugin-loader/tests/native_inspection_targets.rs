// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PACK-NATIVE-EVERY-PLATFORM: every platform a release binary ships for (release/release-targets.json)
//! packs a native plugin image exactly as Linux does. A plugin release owes a sealed pack per platform,
//! and `busbar-plugin-pack pack --native` can only produce one on the platform the image runs on: it
//! stages the image, opens it on the permanent ffi worker, checks the header stamp and `former_names`
//! and runs its describe (`pack_native::inspect` / `stated`). The no-loader refusal is never what a
//! release platform compiles.
//!
//! CI compiles and tests the loader for Linux and macOS only, so this reads the loader's own source
//! and evaluates each item's `cfg` for each release platform: the staged-image inspection chain must
//! be the one compiled there.

use std::path::PathBuf;

use busbar_contract::json::{JsonContainerTrait as _, JsonValueTrait as _};

use syn::parse::Parser;
use syn::punctuated::Punctuated;
use syn::visit::Visit;
use syn::{Attribute, Item, Meta, Token};

/// A release platform's `cfg` facts, from the object format its binary must be.
#[derive(Clone, Copy, Debug)]
struct Platform {
    family: &'static str,
    os: &'static str,
}

impl Platform {
    fn of_format(format: &str) -> Platform {
        match format {
            "elf" => Platform {
                family: "unix",
                os: "linux",
            },
            "macho" => Platform {
                family: "unix",
                os: "macos",
            },
            "pe" => Platform {
                family: "windows",
                os: "windows",
            },
            other => panic!("release-targets.json names object format {other:?}, unknown here"),
        }
    }
}

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Every distinct platform of a release target row.
fn platforms() -> Vec<(String, Platform)> {
    let path = root().join("../../release/release-targets.json");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
    let doc =
        busbar_contract::json::parse_value(text.as_bytes()).expect("release-targets.json parses");
    let rows = doc["targets"].as_array().expect("a targets array");
    let mut out: Vec<(String, Platform)> = Vec::new();
    for row in rows {
        let target = row["target"].as_str().expect("a target name").to_owned();
        let platform = Platform::of_format(row["format"].as_str().expect("a format"));
        if !out
            .iter()
            .any(|(_, p)| p.family == platform.family && p.os == platform.os)
        {
            out.push((target, platform));
        }
    }
    assert!(
        out.iter().any(|(_, p)| p.os == "windows"),
        "release-targets.json ships a Windows binary"
    );
    out
}

fn string_value(value: &syn::Expr) -> String {
    match value {
        syn::Expr::Lit(syn::ExprLit {
            lit: syn::Lit::Str(s),
            ..
        }) => s.value(),
        other => panic!("a cfg value that is not a string: {other:?}"),
    }
}

/// Whether `meta` holds in a production build (no `test`, no feature) for `platform`.
fn holds(meta: &Meta, platform: Platform) -> bool {
    match meta {
        Meta::Path(p) if p.is_ident("unix") => platform.family == "unix",
        Meta::Path(p) if p.is_ident("windows") => platform.family == "windows",
        Meta::Path(p) if p.is_ident("test") => false,
        Meta::NameValue(n) if n.path.is_ident("target_os") => string_value(&n.value) == platform.os,
        Meta::NameValue(n) if n.path.is_ident("target_family") => {
            string_value(&n.value) == platform.family
        }
        Meta::NameValue(n) if n.path.is_ident("feature") => false,
        Meta::List(l) => {
            let nested = Punctuated::<Meta, Token![,]>::parse_terminated
                .parse2(l.tokens.clone())
                .expect("a cfg predicate list");
            let mut values = nested.iter().map(|m| holds(m, platform));
            if l.path.is_ident("all") {
                values.all(|v| v)
            } else if l.path.is_ident("any") {
                values.any(|v| v)
            } else if l.path.is_ident("not") {
                assert_eq!(nested.len(), 1, "not() takes one predicate");
                !holds(&nested[0], platform)
            } else {
                panic!("a cfg predicate this check cannot evaluate: {meta:?}")
            }
        }
        other => panic!("a cfg predicate this check cannot evaluate: {other:?}"),
    }
}

fn compiled(attrs: &[Attribute], platform: Platform) -> bool {
    attrs
        .iter()
        .filter(|a| a.path().is_ident("cfg"))
        .all(|a| holds(&a.parse_args::<Meta>().expect("a cfg predicate"), platform))
}

fn parsed(file: &str) -> syn::File {
    let path = root().join("src").join(file);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path:?}: {e}"));
    syn::parse_file(&text).unwrap_or_else(|e| panic!("{path:?}: {e}"))
}

/// The top-level items of `file` named `name` compiled for `platform`.
fn compiled_items<'a>(file: &'a syn::File, name: &str, platform: Platform) -> Vec<&'a Item> {
    file.items
        .iter()
        .filter(|item| {
            let (ident, attrs) = match item {
                Item::Fn(f) => (&f.sig.ident, &f.attrs),
                Item::Enum(e) => (&e.ident, &e.attrs),
                Item::Struct(s) => (&s.ident, &s.attrs),
                Item::Mod(m) => (&m.ident, &m.attrs),
                _ => return false,
            };
            ident == name && compiled(attrs, platform)
        })
        .collect()
}

/// Whether `item` names `callee` anywhere: a path, a method, a field type or a variant.
fn names(item: &Item, callee: &str) -> bool {
    struct Find<'a>(&'a str, bool);
    impl<'ast> Visit<'ast> for Find<'_> {
        fn visit_ident(&mut self, ident: &'ast syn::Ident) {
            self.1 |= ident == self.0;
        }
    }
    let mut find = Find(callee, false);
    find.visit_item(item);
    find.1
}

/// Exactly one item `file::name` is compiled for `platform`, and it names every one of `callees`.
fn one(
    file: &str,
    source: &syn::File,
    name: &str,
    callees: &[&str],
    (target, platform): (&str, Platform),
) -> Result<(), String> {
    let items = compiled_items(source, name, platform);
    let [item] = items.as_slice() else {
        return Err(format!(
            "{target}: {} items `{name}` in src/{file} are compiled, not exactly one",
            items.len()
        ));
    };
    match callees.iter().find(|callee| !names(item, callee)) {
        Some(missing) => Err(format!(
            "{target}: the `{name}` src/{file} compiles there never reaches `{missing}` \
             (the staged-image loader)"
        )),
        None => Ok(()),
    }
}

#[test]
fn every_release_platform_compiles_the_staged_image_inspection() {
    let pack_native = parsed("pack_native.rs");
    let stage = parsed("stage.rs");
    let lib = parsed("lib.rs");
    let instance = parsed("instance.rs");
    let cold = parsed("cold/mod.rs");
    let mut refused = Vec::new();
    for (target, platform) in platforms() {
        let at = (target.as_str(), platform);
        let checks = [
            one(
                "pack_native.rs",
                &pack_native,
                "inspect",
                &["open_image"],
                at,
            ),
            one(
                "pack_native.rs",
                &pack_native,
                "stated",
                &["describe_with", "inspect_checks", "on_plugin_thread"],
                at,
            ),
            one(
                "pack_native.rs",
                &pack_native,
                "Inspection",
                &["Opened", "Staged"],
                at,
            ),
            one("stage.rs", &stage, "open_image", &["open_staged_file"], at),
            one(
                "stage.rs",
                &stage,
                "open_staged_file",
                &["stage_temp_file", "verify_pinned", "open_on_worker"],
                at,
            ),
            one(
                "stage.rs",
                &stage,
                "open_on_worker",
                &["on_plugin_thread", "open"],
                at,
            ),
            one(
                "stage.rs",
                &stage,
                "close_on_worker",
                &["on_plugin_thread", "close"],
                at,
            ),
            one("stage.rs", &stage, "create_staged", &["create_new"], at),
            one("stage.rs", &stage, "verify_pinned", &["holds_exactly"], at),
            one(
                "stage.rs",
                &stage,
                "release_temp_file",
                &["remove_file"],
                at,
            ),
            one("stage.rs", &stage, "Staged", &["TempFile"], at),
            one("lib.rs", &lib, "ffi_thread", &[], at),
            one("cold/mod.rs", &cold, "ffi_thread", &[], at),
            one(
                "instance.rs",
                &instance,
                "inspect_checks",
                &["ceiling_row"],
                at,
            ),
        ];
        refused.extend(checks.into_iter().filter_map(Result::err));
    }
    assert!(
        refused.is_empty(),
        "native pack inspection is not the staged-image loader on every release platform:\n{}",
        refused.join("\n")
    );
}

/// The value `const name: bool = cfg!(..)` in `file` states for `platform` (the one such const compiled there).
fn cfg_const(file: &syn::File, name: &str, platform: Platform) -> Option<bool> {
    let consts: Vec<&syn::ItemConst> = file
        .items
        .iter()
        .filter_map(|item| match item {
            Item::Const(c) if c.ident == name && compiled(&c.attrs, platform) => Some(c),
            _ => None,
        })
        .collect();
    let [c] = consts.as_slice() else {
        return None;
    };
    match &*c.expr {
        syn::Expr::Macro(m) if m.mac.path.is_ident("cfg") => Some(holds(
            &m.mac.parse_body::<Meta>().expect("a cfg! predicate"),
            platform,
        )),
        other => panic!("{name} is not a cfg! constant: {other:?}"),
    }
}

/// DROPIN: every release platform admits a dropped-in image exactly as Linux does. The verified bytes are staged
/// (a sealed memfd on Linux, else the pinned private temp file re-verified at its name before and after the load)
/// and opened through the one admission path: the same verifier call, the same stamp, agreement and manifest
/// steps, and the same refusals. The boot's `admit_dropped_images` and the admin API's describe-only inspection
/// reach that path everywhere, and `LOADS_DROPPED_IN_PLUGINS` is true on every release platform.
#[test]
fn every_release_platform_admits_dropped_in_images() {
    let admit = parsed("admit.rs");
    let inspect = parsed("inspect.rs");
    let stage = parsed("stage.rs");
    let lib = parsed("lib.rs");
    let boot_path = root().join("../busbar/src/root/min3_boot.rs");
    let boot_text =
        std::fs::read_to_string(&boot_path).unwrap_or_else(|e| panic!("{boot_path:?}: {e}"));
    let boot = syn::parse_file(&boot_text).unwrap_or_else(|e| panic!("{boot_path:?}: {e}"));
    let mut refused = Vec::new();
    for (target, platform) in platforms() {
        let at = (target.as_str(), platform);
        if cfg_const(&admit, "LOADS_DROPPED_IN_PLUGINS", platform) != Some(true) {
            refused.push(format!(
                "{target}: LOADS_DROPPED_IN_PLUGINS is not true (dropped-in images are not admitted)"
            ));
        }
        let checks = [
            one(
                "admit.rs",
                &admit,
                "admit_bytes",
                &["verify_held", "admit_verified"],
                at,
            ),
            one(
                "admit.rs",
                &admit,
                "verify_bytes",
                &[
                    "MAX_IMAGE_BYTES",
                    "sha256",
                    "evaluate_with_verification",
                    "stamp",
                    "checked",
                    "manifest_matches",
                ],
                at,
            ),
            one(
                "admit.rs",
                &admit,
                "admit_verified",
                &["resident", "open_checked", "close_on_worker"],
                at,
            ),
            one("admit.rs", &admit, "open_checked", &["open_image"], at),
            one("lib.rs", &lib, "inspect", &[], at),
            one("inspect.rs", &inspect, "describe", &["verify_held"], at),
            one(
                "inspect.rs",
                &inspect,
                "open_and_describe",
                &["open_checked", "still_loaded"],
                at,
            ),
            one(
                "stage.rs",
                &stage,
                "name_still_loaded",
                &["on_plugin_thread"],
                at,
            ),
            one(
                "../../busbar/src/root/min3_boot.rs",
                &boot,
                "admit_dropped_images",
                &["admit_bytes"],
                at,
            ),
        ];
        refused.extend(checks.into_iter().filter_map(Result::err));
    }
    assert!(
        refused.is_empty(),
        "a release platform does not admit dropped-in images as Linux does:\n{}",
        refused.join("\n")
    );
}

#[test]
fn the_cfg_reading_tells_linux_windows_and_macos_apart() {
    let linux = Platform::of_format("elf");
    let macos = Platform::of_format("macho");
    let windows = Platform::of_format("pe");
    let cfg = |text: &str| syn::parse_str::<Meta>(text).expect("a cfg predicate");
    assert!(
        holds(&cfg("unix"), linux) && holds(&cfg("unix"), macos) && !holds(&cfg("unix"), windows)
    );
    assert!(holds(&cfg("any(unix, windows)"), windows));
    assert!(!holds(&cfg("not(any(unix, windows))"), linux));
    assert!(holds(&cfg("not(unix)"), windows));
    assert!(
        holds(&cfg("target_os = \"macos\""), macos) && !holds(&cfg("target_os = \"macos\""), linux)
    );
    assert!(!holds(&cfg("all(windows, test)"), windows));
    assert!(!holds(&cfg("feature = \"pack\""), linux));
    let lib = parsed("lib.rs");
    assert_eq!(compiled_items(&lib, "admit", windows).len(), 1);
    assert!(compiled_items(&lib, "test_host", linux).is_empty());
}
