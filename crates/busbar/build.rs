// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
//
// BUILD-PROVENANCE STAMP. This build script bakes the OPTIMIZATION POSTURE of the binary into it at
// compile time, so `busbar --build-info` / `busbar --version` can self-report exactly how it was
// built. It exists because of a real incident: a ~20% throughput gap between two releases was
// eventually traced mostly to a BUILD-CONFIG mismatch — a binary built WITHOUT PGO (or without the
// release profile) masquerading as a code regression. A binary that says `pgo=false` / `profile=debug`
// out loud makes the build configuration visible when diagnosing a regression.
//
// WHAT CARGO ACTUALLY EXPOSES to a build script (the honest surface):
//   * PROFILE                 -> "release" | "debug"          (the profile in force)
//   * OPT_LEVEL               -> "0".."3" | "s" | "z"         (the resolved opt-level)
//   * TARGET                  -> the target triple
//   * DEBUG                   -> debuginfo level (NOT debug-assertions)
//   * CARGO_ENCODED_RUSTFLAGS -> the \x1f-separated rustc flags (carries -Cprofile-use for PGO and
//                                -Ctarget-cpu when set via RUSTFLAGS)
// `lto` and the profile-table `debug-assertions` are NOT exposed to build scripts by cargo. So:
//   * debug-assertions is reported by main.rs at runtime via `cfg!(debug_assertions)` (compiled with
//     the binary's own profile — the reliable source), and
//   * profile-table `lto` is reported as unknown here, since no build-time API reveals it.
// Production Cargo builds use scripts/build-provenance-gate.sh as a rustc wrapper. It replaces
// the unverified receipt defaults only on the final dist/default executable compiler invocation,
// using resolved rustc argv for LTO/codegen units and Git source identity at that invocation.
// PGO IS DETECTED ONE WAY, AND ONLY ONE: the `-Cprofile-use` flag appearing in
// CARGO_ENCODED_RUSTFLAGS, the effective compiler flags, is the sole PGO source.
// An environment hint cannot attest that profile data reached the compiler.
// A plain release build without -Cprofile-use therefore reports pgo=false.
//
//
//
//
//
//
//
// The derivation itself lives in src/build_stamp.rs, `include!`d below and mounted by main.rs under
// `#[cfg(test)]`, so the functions that decide what the stamp says are unit-testable rather than
// reachable only through a release build.
//
// THE LINKED TABLES. This script also writes `$OUT_DIR/linked.rs`, which `main.rs` includes: the
// plugins this build links (one table per registration axis) and the root units it composes, read
// out of the manifest's `[package.metadata.busbar.*]` tables and filtered by the enabled cargo
// features — plus a `linked_*` cfg per root-bound seam some enabled entry drives. The generator is
// src/linked_gen.rs, `include!`d below and by the test that judges `main.rs` against the same tables
// (tests/composition_root_names_no_linked_plugin.rs), so what it decides is asserted there.

use std::env;

include!("src/build_stamp.rs");
include!("src/linked_gen.rs");

#[path = "src/link_policy.rs"]
mod link_policy;

#[path = "src/test_source_gen.rs"]
mod test_source_gen;

fn main() {
    println!("cargo:rerun-if-env-changed=BUSBAR_PGO");
    println!("cargo:rerun-if-env-changed=CARGO_ENCODED_RUSTFLAGS");

    println!("cargo:rerun-if-env-changed=BUSBAR_PROVENANCE_SOURCE");
    let manifest = std::fs::read_to_string("Cargo.toml").expect("read Cargo.toml");
    let core = core_dir(&manifest);
    println!(
        "cargo:rerun-if-changed={}",
        core.join("src/test_source_gen.rs").display()
    );
    println!("cargo:rerun-if-changed={}", core.join("build.rs").display());
    println!(
        "cargo:rerun-if-changed={}",
        core.join("src/build_stamp.rs").display()
    );

    println!("cargo:rustc-env=BUSBAR_CORE_DIR={}", core.display());

    let profile = env::var("PROFILE").unwrap_or_else(|_| "unknown".into());
    let opt_level = env::var("OPT_LEVEL").unwrap_or_else(|_| "unknown".into());
    let target = env::var("TARGET").unwrap_or_else(|_| "unknown".into());
    for argument in link_policy::arguments(&target) {
        println!("cargo:rustc-link-arg={argument}");
    }
    println!(
        "cargo:rerun-if-changed={}",
        core.join("src/link_policy.rs").display()
    );
    let encoded_flags = env::var("CARGO_ENCODED_RUSTFLAGS").unwrap_or_default();
    let flags: Vec<&str> = encoded_flags
        .split('\u{1f}')
        .filter(|s| !s.is_empty())
        .collect();

    let pgo = pgo_from_flags(&flags);

    let target_cpu = flag_value(&flags, "target-cpu").unwrap_or_else(|| "default".into());

    let target_features = flag_value(&flags, "target-feature").unwrap_or_else(|| "default".into());

    let lto = flag_value(&flags, "lto").unwrap_or_else(|| "(profile-table)".into());

    for key in [
        "CODEGEN_UNITS",
        "RECEIPT",
        "PACKAGE",
        "MANIFEST",
        "SOURCE_COMMIT",
        "SOURCE_CLEAN",
    ] {
        println!("cargo:rustc-env=BUSBAR_BUILD_{key}=unverified");
    }

    println!("cargo:rustc-env=BUSBAR_BUILD_PROFILE={profile}");
    println!("cargo:rustc-env=BUSBAR_BUILD_OPT_LEVEL={opt_level}");
    println!("cargo:rustc-env=BUSBAR_BUILD_TARGET={target}");
    println!("cargo:rustc-env=BUSBAR_BUILD_TARGET_CPU={target_cpu}");
    println!("cargo:rustc-env=BUSBAR_BUILD_TARGET_FEATURES={target_features}");
    println!("cargo:rustc-env=BUSBAR_BUILD_LTO={lto}");
    println!(
        "cargo:rustc-env=BUSBAR_BUILD_PGO={}",
        if pgo { "true" } else { "false" }
    );

    println!("cargo:rerun-if-changed=Cargo.toml");
    println!(
        "cargo:rerun-if-changed={}",
        core.join("src/linked_gen.rs").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        core.join("src/manifest_rows.rs").display()
    );
    let always_on: Vec<String> = metadata_map(&manifest, "package.metadata.busbar.always-on")
        .into_iter()
        .map(|(key, _)| key)
        .collect();
    // RELBIN (FINDING RELEASE-SHIPS-CORE-ONLY): what this build IS, for `--version` to say. A distribution
    // (dist/default) declares the plugins it links always-on; core alone (crates/busbar) declares none and
    // prints itself as the core host. The release smoke on every platform and `busbar-release build` refuse
    // a binary whose line is not the default distribution with its default planes, so a core-only binary can
    // never again pass as the product.
    let mut linked_plugins: Vec<String> =
        metadata_map(&manifest, "package.metadata.busbar.always-on")
            .into_iter()
            .map(|(key, krate)| format!("{key}={krate}"))
            .collect();
    linked_plugins.sort();
    println!(
        "cargo:rustc-env=BUSBAR_DISTRIBUTION={}",
        env::var("CARGO_PKG_NAME").expect("CARGO_PKG_NAME")
    );
    println!(
        "cargo:rustc-env=BUSBAR_LINKED_PLUGINS={}",
        linked_plugins.join(" ")
    );
    let enabled = |feature: &str| {
        let var = format!("CARGO_FEATURE_{}", feature.to_uppercase().replace('-', "_"));
        always_on.iter().any(|k| k == feature) || env::var_os(var).is_some()
    };
    // An always-on row's former cargo feature reads as on (691cb5d50f: "every cfg(feature) naming
    // them ... is resolved as if on"): the plugin-owned test sources this package mounts through its
    // test contexts still gate on the row's name, and are compiled in, not configured out.
    for key in &always_on {
        println!("cargo::rustc-check-cfg=cfg(feature, values(\"{key}\"))");
        println!("cargo::rustc-cfg=feature=\"{key}\"");
    }
    let (mut source, _) = linked_source(&manifest, &enabled);
    source.push_str(&admin_openapi_source(&manifest));
    let out = std::path::PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR")).join("linked.rs");
    std::fs::write(out, source).expect("write linked.rs");

    let cfgs = build_cfgs(&manifest, &enabled);
    for (cfg, on) in &cfgs {
        println!("cargo::rustc-check-cfg=cfg({cfg})");
        if *on {
            println!("cargo::rustc-cfg={cfg}");
        }
    }
    let axes: Vec<&str> = cfgs
        .iter()
        .filter(|(cfg, on)| *on && cfg.starts_with("linked_axis_"))
        .map(|(cfg, _)| cfg.as_str())
        .collect();
    println!("cargo:rustc-env=BUSBAR_LINKED_AXES={}", axes.join(" "));
    let sections: Vec<String> = metadata_map(&manifest, "package.metadata.busbar.linked-section")
        .into_iter()
        .filter(|(feature, _)| enabled(feature))
        .map(|(_, section)| section)
        .collect();
    println!(
        "cargo:rustc-env=BUSBAR_LINKED_SECTIONS={}",
        sections.join(" ")
    );

    let on: Vec<String> = always_on
        .iter()
        .cloned()
        .chain(declared_features(&manifest))
        .filter(|f| enabled(f))
        .collect();
    println!("cargo:rustc-env=BUSBAR_ENABLED_FEATURES={}", on.join(" "));

    let out_dir = std::path::PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    std::fs::write(
        out_dir.join("linked_native_images.rs"),
        linked_native_images_source(&manifest, &enabled),
    )
    .expect("write linked_native_images.rs");

    // The linked secret sources' scan needle files, as one platform path list the tests read at run
    // time (no generated code is included).
    println!(
        "cargo:rustc-env=BUSBAR_SOURCE_SCAN_NEEDLES={}",
        source_scan_needles(&manifest, &enabled)
    );

    let test_owners = test_source_gen::Owners::load(&manifest);
    std::fs::write(
        out_dir.join("root_test_sources.rs"),
        test_sources_source(&manifest, &test_owners, "root-test-sources", "root", false),
    )
    .expect("write root_test_sources.rs");
    std::fs::write(
        out_dir.join("common_test_sources.rs"),
        test_sources_source(
            &manifest,
            &test_owners,
            "test-common-sources",
            "common",
            true,
        ),
    )
    .expect("write common_test_sources.rs");
    std::fs::write(
        out_dir.join("context_test_sources.rs"),
        context_test_sources_source(&manifest, &test_owners),
    )
    .expect("write context_test_sources.rs");

    let out = std::path::PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"))
        .join("test_operator_auth.rs");
    std::fs::write(out, test_operator_auth_source(&manifest)).expect("write test_operator_auth.rs");
}

/// THE ADMIN API DOCUMENT. `[package.metadata.busbar.admin-openapi] document = "<path>"` (relative
/// to the manifest) names the OpenAPI document this build's admin listener serves at
/// `GET /api/v1/admin/openapi.json`. It is gzipped (flate2's default header: no mtime, no file
/// name, so the output is a pure function of the document) into `$OUT_DIR/admin_openapi.json.gz`,
/// and `linked.rs` carries it as `ADMIN_OPENAPI_GZ`, which `main` installs into the admin service
/// before the admin listener serves (`install_admin_openapi`). A manifest that declares none
/// carries `ADMIN_OPENAPI_GZ = None`: nothing is installed and the admin service answers its own.
fn admin_openapi_source(manifest: &str) -> String {
    let mut out = String::from(
        "\n/// The admin API document this build embeds, gzip-compressed; `None` when it embeds none.\n",
    );
    let Some(document) = metadata_value(
        manifest,
        "package.metadata.busbar.admin-openapi",
        "document",
    ) else {
        out.push_str("pub(crate) static ADMIN_OPENAPI_GZ: Option<&[u8]> = None;\n");
        return out;
    };
    let here = std::path::PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("manifest dir"));
    let path = here.join(&document);
    println!("cargo:rerun-if-changed={}", path.display());
    let json = std::fs::read(&path).unwrap_or_else(|e| {
        panic!(
            "Cargo.toml: the admin-openapi document {}: {e}",
            path.display()
        )
    });
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::best());
    std::io::Write::write_all(&mut gz, &json).expect("gzip the admin API document");
    let gz = gz
        .finish()
        .expect("finish the gzip of the admin API document");
    let at = std::path::PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"))
        .join("admin_openapi.json.gz");
    std::fs::write(&at, gz).expect("write admin_openapi.json.gz into OUT_DIR");
    let at = at.to_str().expect("an OUT_DIR path is UTF-8");
    out.push_str(&format!(
        "pub(crate) static ADMIN_OPENAPI_GZ: Option<&[u8]> = Some(include_bytes!({at:?}));\n"
    ));
    out
}

fn core_dir(manifest: &str) -> std::path::PathBuf {
    let here = std::path::PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("manifest dir"));
    match metadata_value(manifest, "package.metadata.busbar.core", "dir") {
        Some(dir) => here.join(dir).canonicalize().expect("core dir"),
        None => here,
    }
}

fn test_operator_auth_source(manifest: &str) -> String {
    let idents: Vec<String> = test_linked_list(manifest, "operator-auth")
        .iter()
        .map(|c| c.replace('-', "_"))
        .collect();
    let mut out = String::from("// @generated by build.rs from Cargo.toml metadata.\n");
    for id in &idents {
        out.push_str(&format!("extern crate {id} as _;\n"));
    }
    out.push_str("macro_rules! for_each_operator_auth_row {\n    ($f:expr) => {{\n");
    for id in &idents {
        out.push_str(&format!("        ($f)(&{id}::PLUGIN);\n"));
    }
    out.push_str("    }};\n}\n");
    out
}

fn test_linked_list(manifest: &str, key: &str) -> Vec<String> {
    let header = "[package.metadata.busbar.test-linked]";
    let (mut in_table, mut collecting, mut body) = (false, false, String::new());
    for line in manifest.lines() {
        let code = line.split('#').next().unwrap_or("").trim();
        if !collecting && code.starts_with('[') {
            in_table = code == header;
            continue;
        }
        if collecting {
            body.push_str(code);
        } else if in_table {
            if let Some((k, v)) = code.split_once('=') {
                if k.trim() == key {
                    collecting = true;
                    body.push_str(v.trim());
                }
            }
        }
        if collecting && body.contains(']') {
            break;
        }
    }
    if !collecting {
        return Vec::new();
    }
    let list: Vec<String> = body
        .trim()
        .trim_start_matches('[')
        .split(']')
        .next()
        .unwrap_or("")
        .split(',')
        .map(|s| s.trim().trim_matches('"').to_string())
        .filter(|s| !s.is_empty())
        .collect();
    assert!(
        !list.is_empty(),
        "Cargo.toml: `{key}` under `{header}` is empty"
    );
    list
}

// Owners declare source-only test paths in package metadata, without exporting
// test helpers through a production plugin library.
fn test_sources_source(
    manifest: &str,
    owners: &test_source_gen::Owners,
    table: &str,
    source: &str,
    reexport: bool,
) -> String {
    let mut out = format!("// @generated from package.metadata.busbar.{table}.\n");
    for (module, krate) in metadata_map(manifest, &format!("package.metadata.busbar.{table}")) {
        out.push_str(&owners.module(&krate, source, &module));
        if reexport {
            out.push_str(&format!("pub use {module}::*;\n"));
        }
    }
    out
}

// The same source-owner boundary can mount tests beneath private host modules.
// Context names are assembly data. Assemblies must account for every mounted context;
// neutral core builds do not acquire source owners merely by mounting a context.
fn context_test_sources_source(manifest: &str, owners: &test_source_gen::Owners) -> String {
    let mut out = String::from("// @generated from package.metadata.busbar.test-source-contexts.\nmacro_rules! owner_test_sources {\n");
    for (context, owner) in metadata_map(manifest, "package.metadata.busbar.test-source-contexts") {
        test_source_gen::identifier(&context);
        out.push_str(&format!(
            "    ({context}) => {{ {} }};\n",
            owners.context(&owner, &context)
        ));
    }
    if metadata_value(manifest, "package.metadata.busbar.core", "dir").is_some() {
        out.push_str(
            "    ($context:ident) => { compile_error!(concat!(\"missing assembly test source context: \", stringify!($context))); };\n",
        );
    } else {
        out.push_str("    ($context:ident) => {};\n");
    }
    out.push_str("}\n");
    out
}

/// Each linked secret source owner's `tests/source_scan_needles.json`, joined as a platform path list
/// (`std::env::join_paths`); empty when no source is linked.
fn source_scan_needles(manifest: &str, enabled: &dyn Fn(&str) -> bool) -> String {
    // The secret sources are the native secret images the test rig links (`test-linked.secrets`); the
    // secret-doors axis that used to name them is gone with the door secret path (WP3 step 2).
    let sources = test_linked_list(manifest, "secrets");
    let features = declared_features(manifest);
    let required = required_deps(manifest);
    let out_dir = std::path::PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let mut files = Vec::new();
    for (feature, krate) in metadata_map(manifest, "package.metadata.busbar.linked") {
        let is_source = sources.contains(&krate);
        let always = !features.contains(&feature) && required.contains(&krate);
        if !is_source || !(enabled(&feature) || always) {
            continue;
        }
        let links = format!("busbar-source-scan-{krate}");
        let var = format!(
            "DEP_{}_SOURCE_SCAN_NEEDLES",
            links.to_uppercase().replace('-', "_")
        );
        println!("cargo:rerun-if-env-changed={var}");
        let at = match env::var(&var) {
            Ok(at) => at,
            Err(_) if !enabled("test-harness") => continue,
            Err(e) => panic!(
                "{krate}: source-scan owner metadata is required under test-harness ({var}): {e}"
            ),
        };
        if let Err(e) =
            metadata_is_the_crates_own(&krate, &at, "tests/source_scan_needles.json", &links)
        {
            panic!("{var}: {e}");
        }
        println!("cargo:rerun-if-changed={at}");
        // Carried into `OUT_DIR`: the test reads the needles at run time, and the owner's checkout
        // (a cargo-home path) is not this build's to keep.
        let kept = out_dir.join(format!("source-scan-needles-{krate}.json"));
        std::fs::copy(&at, &kept)
            .unwrap_or_else(|e| panic!("{at}: copy to {}: {e}", kept.display()));
        files.push(
            kept.into_os_string()
                .into_string()
                .expect("an OUT_DIR path is UTF-8"),
        );
    }
    env::join_paths(&files)
        .expect("a source owner's scan needle path joins a path list")
        .into_string()
        .expect("a source owner's scan needle path is UTF-8")
}

fn metadata_is_the_crates_own(
    krate: &str,
    at: &str,
    relative: &str,
    want_links: &str,
) -> Result<(), String> {
    use std::path::{Component, Path};
    let path = Path::new(at);
    if !path.is_absolute()
        || path
            .components()
            .any(|c| matches!(c, Component::CurDir | Component::ParentDir))
        || !path.ends_with(relative)
    {
        return Err(format!(
            "`{at}` is not `<{krate}'s manifest dir>/{relative}`"
        ));
    }
    let dir = path
        .ancestors()
        .nth(Path::new(relative).components().count())
        .ok_or_else(|| format!("`{at}` has no crate directory"))?;
    let canonical_dir = dir.canonicalize().map_err(|e| format!("`{at}`: {e}"))?;
    let canonical_path = path.canonicalize().map_err(|e| format!("`{at}`: {e}"))?;
    if canonical_path != canonical_dir.join(relative) {
        return Err(format!("`{at}` leaves {krate}'s own metadata path"));
    }
    println!(
        "cargo:rerun-if-changed={}",
        dir.join("Cargo.toml").display()
    );
    let manifest = std::fs::read_to_string(dir.join("Cargo.toml"))
        .map_err(|e| format!("`{at}`: {}: {e}", dir.join("Cargo.toml").display()))?;
    let (mut name, mut links, mut in_package) = (None, None, false);
    for line in manifest.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.starts_with('[') {
            in_package = line == "[package]";
            continue;
        }
        if let (true, Some((k, v))) = (in_package, line.split_once('=')) {
            let v = v.trim().trim_matches('"').to_string();
            match k.trim() {
                "name" => name = Some(v),
                "links" => links = Some(v),
                _ => {}
            }
        }
    }
    if name.as_deref() == Some(krate) && links.as_deref() == Some(want_links) {
        Ok(())
    } else {
        Err(format!(
            "`{at}` is not {krate}'s own metadata: {} names package {name:?}, links {links:?}",
            dir.join("Cargo.toml").display()
        ))
    }
}

fn linked_native_images_source(manifest: &str, enabled: &dyn Fn(&str) -> bool) -> String {
    let axes = metadata_map(manifest, "package.metadata.busbar.linked-axes");
    let entries = metadata_map(manifest, "package.metadata.busbar.linked-entry");
    let mut out = String::from(
        "// @generated from the same MIN-3 image rows as the composition root.\n\
         pub(crate) static LINKED_NATIVE_IMAGES: &[fn() -> Result<\
         ::busbar_plugin_loader::admit::Admitted, \
         ::busbar_plugin_loader::refusal::Refusal>] = &[\n",
    );
    for (feature, krate) in metadata_map(manifest, "package.metadata.busbar.linked") {
        if !enabled(&feature)
            || !axes.iter().any(|(key, list)| {
                *key == feature && list.split_whitespace().any(|axis| axis == MIN3_AXIS)
            })
        {
            continue;
        }
        let entry = entries
            .iter()
            .find(|(key, _)| *key == feature)
            .or_else(|| entries.iter().find(|(key, _)| *key == krate))
            .map_or_else(|| ident(&krate), |(_, path)| path.clone());
        out.push_str(&format!(
            "    || ::busbar_plugin_loader::admit::admit_linked(&{entry}::PLUGIN),\n"
        ));
    }
    out.push_str("];\n");
    out
}

#[cfg(test)]
mod test_source_context_tests {
    use super::context_test_sources_source;

    #[test]
    fn missing_assembly_context_refuses_compilation_but_neutral_core_stays_independent() {
        let base = std::env::var_os("BUSBAR_TEST_TMP")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        let directory = base.join(format!("source-context-{}", std::process::id()));
        std::fs::create_dir_all(&directory).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(directory.clone());
        let compile = |manifest: &str, invocation: &str, fixture: &str| {
            let input = directory.join("context.rs");
            std::fs::write(
                &input,
                format!(
                    "{fixture}\n{}\n{invocation}\nfn main() {{}}\n",
                    context_test_sources_source(manifest)
                ),
            )
            .unwrap();
            std::process::Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
                .arg("--edition=2021")
                .arg("--crate-name=source_context")
                .arg(&input)
                .arg("-o")
                .arg(directory.join("context"))
                .output()
                .expect("compile the generated test source context")
        };
        let assembly = "[package.metadata.busbar.core]\ndir = \"../../crates/busbar\"\n";
        let missing = compile(assembly, "owner_test_sources!(omitted_context);", "");
        let error = String::from_utf8_lossy(&missing.stderr);
        assert!(
            !missing.status.success(),
            "an omitted assembly context compiled"
        );
        assert!(
            error.contains("missing assembly test source context: omitted_context"),
            "{error}"
        );
        let neutral = compile("", "owner_test_sources!(omitted_context);", "");
        assert!(
            neutral.status.success(),
            "{}",
            String::from_utf8_lossy(&neutral.stderr)
        );
        let declared = compile(
            &format!("{assembly}[package.metadata.busbar.test-source-contexts]\nknown_context = \"fixture-owner\"\n"),
            "owner_test_sources!(known_context); const _: u8 = OWNER_WITNESS;",
            r#"extern crate self as fixture_owner;
                #[macro_export]
                macro_rules! __busbar_context_tests {
                    (known_context, "fixture-owner") => { const OWNER_WITNESS: u8 = 1; };
                }"#,
        );
        assert!(
            declared.status.success(),
            "{}",
            String::from_utf8_lossy(&declared.stderr)
        );
    }
}
